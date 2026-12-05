package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/layou233/zbproxy/v3/common/mcprotocol"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/layou233/zbproxy/v3/config"
)

type fakeRuntime struct {
	fail  bool
	calls int
}

func (f *fakeRuntime) ApplyConfig(_ *config.Root, commit func() error) error {
	f.calls++
	if f.fail {
		return errors.New("bind failed")
	}
	if commit != nil {
		return commit()
	}
	return nil
}
func networkFixture(t *testing.T) (*NetworkManager, *fakeRuntime, string) {
	t.Helper()
	root := &config.Root{Services: []*config.Service{{Name: "game", Bind: "127.0.0.1", Listen: 25565, DefaultOutbound: "us"}}, Router: config.Router{DefaultOutbound: "RESET"}, Outbounds: []*config.Outbound{{Name: "us", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1080", Username: "user", Password: "secret"}}}}
	data, _ := json.Marshal(root)
	var raw map[string]json.RawMessage
	json.Unmarshal(data, &raw)
	raw["EncryptionClient"] = json.RawMessage(`[{"ServerAddress":"keep.example","Password":"keep"}]`)
	data, _ = json.Marshal(raw)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	runtime := &fakeRuntime{}
	m, err := OpenNetworkManager(path, root, runtime)
	if err != nil {
		t.Fatal(err)
	}
	return m, runtime, path
}

func TestNetworkSavePreservesSecretsUnknownFieldsAndRevision(t *testing.T) {
	m, _, path := networkFixture(t)
	state := m.Snapshot()
	if state.Outbounds[0].ProxyOptions.Password != "" || !state.ProxyPasswords["us"] {
		t.Fatal("secret was exposed or missing password indicator")
	}
	state.Outbounds[0].TargetPort = 25566
	if err := m.Save(state); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	var raw map[string]json.RawMessage
	json.Unmarshal(data, &raw)
	if !bytes.Contains(raw["Outbounds"], []byte(`"Password": "secret"`)) || !bytes.Contains(raw["EncryptionClient"], []byte("keep.example")) {
		t.Fatal("password or unknown top-level configuration was lost")
	}
	if err := m.Save(state); err == nil {
		t.Fatal("stale revision accepted")
	}
	fresh := m.Snapshot()
	fresh.Outbounds[0].ProxyOptions.Type = "direct"
	if err := m.Save(fresh); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().ProxyPasswords["us"] {
		t.Fatal("switching to direct kept the password")
	}
}

func TestNetworkRejectsDanglingRoutesAndFailedApply(t *testing.T) {
	m, runtime, path := networkFixture(t)
	before, _ := os.ReadFile(path)
	state := m.Snapshot()
	state.Outbounds = nil
	if err := m.Save(state); err == nil {
		t.Fatal("dangling default outbound accepted")
	}
	state = m.Snapshot()
	state.PlayerRoutes = []config.PlayerRoute{{Enabled: true, Service: "missing", Kind: "name", Value: "Steve", Outbound: "us"}}
	if err := m.Save(state); err == nil {
		t.Fatal("missing service accepted")
	}
	state = m.Snapshot()
	runtime.fail = true
	state.Services[0].Listen = 25566
	if err := m.Save(state); err == nil {
		t.Fatal("runtime error hidden")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) || m.Snapshot().Revision != 0 {
		t.Fatal("failed update changed active state")
	}
}

func TestNetworkSaveWithLegacyRouting(t *testing.T) {
	for _, mode := range []string{"global", "service-list", "conditional"} {
		t.Run(mode, func(t *testing.T) {
			m, _, path := networkFixture(t)
			root := cloneRoot(m.current)
			root.Services[0].DefaultOutbound = ""
			switch mode {
			case "global":
				root.Router.DefaultOutbound = "us"
			case "service-list":
				root.Router.Rules = []*config.Rule{{Type: config.RuleTypeServiceName, Parameter: json.RawMessage(`["game"]`), Outbound: "us"}}
			case "conditional":
				root.Router.Rules = []*config.Rule{{Type: config.RuleTypeServiceName, Parameter: json.RawMessage(`"other"`), Invert: true, Outbound: "us"}}
			}
			data, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			m, err = OpenNetworkManager(path, root, &fakeRuntime{})
			if err != nil {
				t.Fatal(err)
			}
			state := m.Snapshot()
			if state.Services[0].DefaultOutbound != "" {
				t.Fatal("legacy routing unexpectedly replaced")
			}
			state.Outbounds = append(state.Outbounds, &config.Outbound{Name: "new", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}})
			if err := m.Save(state); err != nil {
				t.Fatalf("adding an outbound with legacy routing: %v", err)
			}
			data, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var saved struct {
				Services []*config.Service
				Router   config.Router
			}
			if err := json.Unmarshal(data, &saved); err != nil {
				t.Fatal(err)
			}
			want, _ := json.Marshal(root.Router)
			got, _ := json.Marshal(saved.Router)
			if !bytes.Equal(got, want) || saved.Services[0].DefaultOutbound != "" {
				t.Fatalf("legacy routing changed: %s -> %s", want, got)
			}
			state = m.Snapshot()
			state.Outbounds = state.Outbounds[1:]
			if err := m.Save(state); err == nil {
				t.Fatal("removed an outbound still referenced by legacy routing")
			}
		})
	}
}

func TestNetworkAPIRequiresAuthenticationAndMutationHeader(t *testing.T) {
	m, _, _ := networkFixture(t)
	store, _ := OpenStore(filepath.Join(t.TempDir(), "whitelist.json"))
	server, err := NewManagedServer("127.0.0.1:0", "admin", "password", store, m)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "http://127.0.0.1/api/network", nil)
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatal("network API bypassed auth")
	}
	request = httptest.NewRequest("PUT", "http://127.0.0.1/api/network", bytes.NewBufferString(`{}`))
	request.SetBasicAuth("admin", "password")
	response = httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatal("network API bypassed mutation header")
	}
}

func TestMinecraftProbeChecksStatusAndEcho(t *testing.T) {
	m, _, _ := networkFixture(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for i := 0; i < 3; i++ {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			func() {
				defer c.Close()
				if _, err = readPacket(c); err != nil {
					return
				}
				if _, err = readPacket(c); err != nil {
					return
				}
				body := []byte(`{"version":{"name":"test","protocol":47},"players":{"max":20,"online":0}}`)
				var response bytes.Buffer
				response.WriteByte(0)
				writeVarString(&response, body)
				writePacket(c, response.Bytes())
				p, err := readPacket(c)
				if err == nil {
					writePacket(c, p)
				}
			}()
		}
	}()
	m.current.Outbounds[0].ProxyOptions = config.ProxyOptions{Type: "direct"}
	m.current.Outbounds[0].TargetAddress = "127.0.0.1"
	m.current.Outbounds[0].TargetPort = uint16(listener.Addr().(*net.TCPAddr).Port)
	result, err := m.Probe(context.Background(), "us", "minecraft")
	if err != nil || result.Successful != 3 || result.AverageMS == nil {
		t.Fatalf("probe: %+v %v", result, err)
	}
	for _, sample := range result.Samples {
		if sample.ConnectMS == nil || sample.PingMS == nil || sample.Error != "" {
			t.Fatalf("sample: %+v", sample)
		}
	}
}

func writeVarString(w *bytes.Buffer, value []byte) {
	mcprotocol.VarInt(len(value)).WriteTo(w)
	w.Write(value)
}

func TestNetworkWatchSurvivesAtomicReplacements(t *testing.T) {
	m, _, path := networkFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errors := make(chan error, 4)
	if err := m.Watch(ctx, func(err error) { errors <- err }); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]json.RawMessage
		json.Unmarshal(data, &raw)
		services, _ := json.Marshal([]*config.Service{{Name: "game", Bind: "127.0.0.1", Listen: uint16(25565 + i), DefaultOutbound: "us"}})
		raw["Services"], raw["Log"] = services, json.RawMessage(`{"Level":"warn"}`)
		data, _ = json.Marshal(raw)
		if err = saveAtomic(path, data); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for m.Snapshot().Revision < uint64(i) && time.Now().Before(deadline) {
			select {
			case err := <-errors:
				t.Fatal(err)
			default:
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := m.Snapshot(); got.Revision != uint64(i) || got.Services[0].Listen != uint16(25565+i) {
			t.Fatalf("replacement %d not applied: %+v", i, got)
		}
	}
	state := m.Snapshot()
	if err := m.Save(state); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if m.Snapshot().Revision != state.Revision+1 {
		t.Fatal("watcher reapplied an update already saved through the website")
	}
}

func TestGroupedPlayerRoutesAndExclusiveAssignment(t *testing.T) {
	m, runtime, path := networkFixture(t)
	state := m.Snapshot()
	state.PlayerRoutes = []config.PlayerRoute{{Kind: "name", Players: []string{"Steve", "Alex"}, Outbound: "us", Enabled: true}}
	if err := m.Save(state); err != nil {
		t.Fatal(err)
	}
	if got := m.Snapshot().PlayerRoutes[0].Players; len(got) != 2 {
		t.Fatalf("lost group: %v", got)
	}
	before, _ := os.ReadFile(path)
	calls := runtime.calls
	for _, conflict := range []config.PlayerRoute{
		{Kind: "name", Value: "sTeVe", Service: "game", Outbound: "us", Enabled: true},
		{Kind: "name", Players: []string{"Bob", "ALEX"}, Outbound: "us", Enabled: false},
	} {
		state = m.Snapshot()
		state.PlayerRoutes = append(state.PlayerRoutes, conflict)
		if err := m.Save(state); err == nil {
			t.Fatal("duplicate player accepted across service/status/legacy format")
		}
	}
	state = m.Snapshot()
	state.PlayerRoutes = []config.PlayerRoute{{Kind: "name", Players: []string{"Bob", "BOB"}, Outbound: "us"}}
	if err := m.Save(state); err == nil {
		t.Fatal("duplicate within group accepted")
	}
	state.PlayerRoutes[0].Players = []string{}
	if err := m.Save(state); err == nil {
		t.Fatal("empty group accepted")
	}
	state.PlayerRoutes[0].Players = []string{"invalid-name"}
	if err := m.Save(state); err == nil {
		t.Fatal("invalid group accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) || runtime.calls != calls {
		t.Fatal("rejected group changed file/runtime")
	}
	state = m.Snapshot()
	state.PlayerRoutes[0].Players = []string{"Alex"}
	state.PlayerRoutes = append(state.PlayerRoutes, config.PlayerRoute{Kind: "name", Players: []string{"STEVE"}, Service: "game", Outbound: "us", Enabled: true})
	if err := m.Save(state); err != nil {
		t.Fatalf("released player could not be reassigned: %v", err)
	}
}

func TestRandomOneToOneBindingAndPrioritizedPlayersAPI(t *testing.T) {
	m, _, _ := networkFixture(t)
	state := m.Snapshot()
	state.Outbounds = []*config.Outbound{
		{Name: "direct-default", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "direct"}},
		{Name: "proxy-used", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1081"}},
		{Name: "proxy-old", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1082"}},
		{Name: "proxy-new", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1083"}},
	}
	state.Services[0].DefaultOutbound = "direct-default"
	state.PlayerRoutes = []config.PlayerRoute{
		{Enabled: true, Kind: "name", Players: []string{"BoundPlayer"}, Outbound: "proxy-used"},
	}
	if err := m.Save(state); err != nil {
		t.Fatal(err)
	}

	store := openTestStore(t)
	for _, name := range []string{"UnboundOld", "BoundPlayer", "UnboundMid", "UnboundNew"} {
		if _, err := store.UpdatePlayers([]string{name}, nil); err != nil {
			t.Fatal(err)
		}
	}

	server, err := NewManagedServer("127.0.0.1:0", "admin", "password", store, m)
	if err != nil {
		t.Fatal(err)
	}

	// Route picker API returns selectable newest-first and assigned players last.
	req := httptest.NewRequest("GET", "http://127.0.0.1/api/players?prioritize=route", nil)
	req.SetBasicAuth("admin", "password")
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("prioritize=route: %d %s", rec.Code, rec.Body.String())
	}
	var page Page
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	wantPlayers := []string{"UnboundNew", "UnboundMid", "UnboundOld", "BoundPlayer"}
	if len(page.Players) != len(wantPlayers) || page.Players[0] != "UnboundNew" || page.Players[3] != "BoundPlayer" {
		t.Fatalf("unexpected prioritized players: got %v, want %v", page.Players, wantPlayers)
	}

	// Preview endpoint lists unbound players newest-first and unused outbounds newest-first.
	req = httptest.NewRequest("GET", "http://127.0.0.1/api/routes/random-bind", nil)
	req.SetBasicAuth("admin", "password")
	rec = httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body.String())
	}
	var preview RandomBindPreview
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if len(preview.UnboundPlayers) != 3 || preview.UnboundPlayers[0] != "UnboundNew" {
		t.Fatalf("unexpected unbound players: %+v", preview.UnboundPlayers)
	}
	if len(preview.UnusedOutbounds) != 3 || preview.UnusedOutbounds[0].Name != "proxy-new" || !preview.UnusedOutbounds[0].Recommended || preview.UnusedOutbounds[2].Name != "direct-default" || preview.UnusedOutbounds[2].Recommended {
		t.Fatalf("unexpected unused outbounds: %+v", preview.UnusedOutbounds)
	}

	// Random bind pairs 2 recommended proxy outbounds 1-to-1 with 2 of the 3 unbound players.
	body, _ := json.Marshal(RandomBindRequest{
		Revision:  preview.Revision,
		Service:   "game",
		Outbounds: []string{"proxy-new", "proxy-old"},
	})
	req = httptest.NewRequest("POST", "http://127.0.0.1/api/routes/random-bind", bytes.NewReader(body))
	req.SetBasicAuth("admin", "password")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZBProxy-Admin", "1")
	rec = httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("random bind: %d %s", rec.Code, rec.Body.String())
	}
	var result RandomBindResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Bindings) != 2 || result.RemainingPlayers != 1 || result.RemainingOutbounds != 0 {
		t.Fatalf("unexpected random bind result: %+v", result)
	}
	usedOut := map[string]bool{}
	usedPl := map[string]bool{}
	for _, b := range result.Bindings {
		if b.Player == "BoundPlayer" || b.Outbound == "proxy-used" || b.Outbound == "direct-default" {
			t.Fatalf("bound unexpected target: %+v", b)
		}
		if usedOut[b.Outbound] || usedPl[b.Player] {
			t.Fatalf("duplicate 1-to-1 assignment: %+v", result.Bindings)
		}
		usedOut[b.Outbound], usedPl[b.Player] = true, true
	}
	if len(result.State.PlayerRoutes) != 3 {
		t.Fatalf("expected 3 total routes, got %d", len(result.State.PlayerRoutes))
	}

	// Re-submitting an already-used outbound or stale revision fails cleanly.
	req = httptest.NewRequest("POST", "http://127.0.0.1/api/routes/random-bind", bytes.NewReader(body))
	req.SetBasicAuth("admin", "password")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZBProxy-Admin", "1")
	rec = httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("stale random bind accepted: %d", rec.Code)
	}
}

func TestDeletePlayersCascadesWhitelistAndRoutesKeepingOutbounds(t *testing.T) {
	m, _, _ := networkFixture(t)
	state := m.Snapshot()
	state.Outbounds = []*config.Outbound{
		{Name: "default-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "direct"}},
		{Name: "solo-out-1", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1081", Username: "u1", Password: "secret-password-1"}},
		{Name: "solo-out-legacy", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1082"}},
		{Name: "shared-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1083"}},
		{Name: "other-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1084"}},
	}
	state.Services[0].DefaultOutbound = "default-out"
	state.PlayerRoutes = []config.PlayerRoute{
		{Enabled: true, Kind: "name", Players: []string{"SoloOne"}, Outbound: "solo-out-1"},
		{Enabled: true, Kind: "name", Value: "SoloLegacy", Outbound: "solo-out-legacy"},
		{Enabled: true, Kind: "name", Players: []string{"SharedRemove", "SharedKeep"}, Outbound: "shared-out"},
		{Enabled: true, Kind: "name", Players: []string{"DefaultBound"}, Outbound: "default-out"},
		{Enabled: true, Kind: "name", Players: []string{"Untouched"}, Outbound: "other-out"},
	}
	if err := m.Save(state); err != nil {
		t.Fatal(err)
	}

	store := openTestStore(t)
	allPlayers := []string{"SoloOne", "SoloLegacy", "SharedRemove", "SharedKeep", "DefaultBound", "Untouched"}
	if _, err := store.UpdatePlayers(allPlayers, nil); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := store.Update(&on, allPlayers, nil); err != nil {
		t.Fatal(err)
	}

	server, err := NewManagedServer("127.0.0.1:0", "admin", "password", store, m)
	if err != nil {
		t.Fatal(err)
	}

	// Batch DELETE removes existing players (case-insensitively), skips missing names,
	// removes whitelist entries, removes/updates player routes, and ALWAYS preserves
	// every outbound and its saved proxy credentials.
	req := httptest.NewRequest("DELETE", "http://127.0.0.1/api/players", bytes.NewBufferString(`{"names":["soloone","SOLOLEGACY","SharedRemove","DefaultBound","NeverExisted"]}`))
	req.SetBasicAuth("admin", "password")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZBProxy-Admin", "1")
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("cascade delete: %d %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["changed"] != float64(4) || resp["removed_routes"] != float64(3) || resp["updated_routes"] != float64(1) {
		t.Fatalf("unexpected counts: %+v", resp)
	}
	if _, exists := resp["removed_outbounds"]; exists {
		t.Fatalf("unexpected removed_outbounds field: %+v", resp)
	}

	// Whitelist & registration updated.
	for _, removed := range []string{"SoloOne", "SoloLegacy", "SharedRemove", "DefaultBound"} {
		if store.AllowPlayer(removed) {
			t.Fatalf("removed player %s still allowed by whitelist", removed)
		}
	}
	if !store.AllowPlayer("SharedKeep") || !store.AllowPlayer("Untouched") {
		t.Fatal("untouched players lost whitelist access")
	}

	// Routes updated while ALL 5 outbounds and proxy passwords stay intact.
	after := m.Snapshot()
	if len(after.Outbounds) != 5 {
		t.Fatalf("expected all 5 outbounds preserved, got %d", len(after.Outbounds))
	}
	if !after.ProxyPasswords["solo-out-1"] {
		t.Fatal("lost saved proxy password on preserved outbound solo-out-1")
	}
	if len(after.PlayerRoutes) != 2 {
		t.Fatalf("expected 2 remaining routes, got %+v", after.PlayerRoutes)
	}
	if len(after.PlayerRoutes[0].Players) != 1 || after.PlayerRoutes[0].Players[0] != "SharedKeep" {
		t.Fatalf("shared route not updated cleanly: %+v", after.PlayerRoutes[0])
	}
}

func TestDeleteAllPlayersCascadesAndRejectsInvalidRequests(t *testing.T) {
	m, _, _ := networkFixture(t)
	state := m.Snapshot()
	state.Outbounds = []*config.Outbound{
		{Name: "default-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "direct"}},
		{Name: "solo-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1081", Username: "u1", Password: "p1"}},
		{Name: "group-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1082", Username: "u2", Password: "p2"}},
		{Name: "shared-ext-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1083"}},
		{Name: "uuid-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1084"}},
		{Name: "unused-out", TargetAddress: "mc.example", TargetPort: 25565, Minecraft: &config.MinecraftService{}, ProxyOptions: config.ProxyOptions{Type: "socks5", Address: "127.0.0.1:1085"}},
	}
	state.Services[0].DefaultOutbound = "default-out"
	state.PlayerRoutes = []config.PlayerRoute{
		{Enabled: true, Kind: "name", Players: []string{"SoloOne"}, Outbound: "solo-out"},
		{Enabled: true, Kind: "name", Players: []string{"GroupA", "GroupB"}, Outbound: "group-out"},
		{Enabled: true, Kind: "name", Players: []string{"SharedReg", "ExternalOnly"}, Outbound: "shared-ext-out"},
		{Enabled: true, Kind: "name", Value: "DefaultBound", Outbound: "default-out"},
		{Enabled: true, Kind: "uuid", Value: "0123456789abcdef0123456789abcdef", Outbound: "uuid-out"},
	}
	if err := m.Save(state); err != nil {
		t.Fatal(err)
	}

	store := openTestStore(t)
	registered := []string{"SoloOne", "GroupA", "GroupB", "SharedReg", "DefaultBound", "UnboundExtra"}
	if _, err := store.UpdatePlayers(registered, nil); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := store.Update(&on, []string{"SoloOne", "GroupA", "UnboundExtra"}, nil); err != nil {
		t.Fatal(err)
	}

	server, err := NewManagedServer("127.0.0.1:0", "admin", "password", store, m)
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path, body string, csrf bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, bytes.NewBufferString(body))
		req.SetBasicAuth("admin", "password")
		req.Header.Set("Content-Type", "application/json")
		if csrf {
			req.Header.Set("X-ZBProxy-Admin", "1")
		}
		rec := httptest.NewRecorder()
		server.Handler.ServeHTTP(rec, req)
		return rec
	}

	// Reject invalid combinations and missing CSRF header.
	if rec := doReq("DELETE", "/api/players", `{"all":true}`, false); rec.Code != 403 {
		t.Fatalf("missing CSRF header: got %d", rec.Code)
	}
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/players", `{"all":true}`},
		{"DELETE", "/api/whitelist", `{"all":true}`},
		{"DELETE", "/api/players", `{"all":true,"names":["SoloOne"]}`},
		{"DELETE", "/api/players", `{"all":false}`},
	} {
		if rec := doReq(tc.method, tc.path, tc.body, true); rec.Code != 400 {
			t.Fatalf("%s %s %s: got %d, want 400 (%s)", tc.method, tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}

	// Delete all registered players: clears registry, whitelist, and routes while keeping ALL outbounds.
	rec := doReq("DELETE", "/api/players", `{"all":true}`, true)
	if rec.Code != 200 {
		t.Fatalf("delete all: %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["changed"] != float64(len(registered)) || resp["removed_routes"] != float64(3) || resp["updated_routes"] != float64(1) {
		t.Fatalf("unexpected delete-all counts: %+v", resp)
	}
	if _, exists := resp["removed_outbounds"]; exists {
		t.Fatalf("unexpected removed_outbounds field: %+v", resp)
	}
	if got := store.ListPlayers("", 1).Total; got != 0 {
		t.Fatalf("expected 0 registered players, got %d", got)
	}
	if got := store.List("", 1).Total; got != 0 {
		t.Fatalf("expected 0 whitelisted players, got %d", got)
	}
	if store.AllowPlayer("SoloOne") {
		t.Fatal("whitelist still allows removed player")
	}

	after := m.Snapshot()
	if len(after.Outbounds) != 6 {
		t.Fatalf("expected all 6 outbounds preserved, got %d", len(after.Outbounds))
	}
	if !after.ProxyPasswords["solo-out"] || !after.ProxyPasswords["group-out"] {
		t.Fatal("lost saved proxy password after deleting all players")
	}
	if len(after.PlayerRoutes) != 2 || len(after.PlayerRoutes[0].Players) != 1 || after.PlayerRoutes[0].Players[0] != "ExternalOnly" || after.PlayerRoutes[1].Kind != "uuid" {
		t.Fatalf("unexpected remaining routes: %+v", after.PlayerRoutes)
	}

	// Repeating on empty registry is a clean no-op without bumping revision.
	rev := after.Revision
	rec = doReq("DELETE", "/api/players", `{"all":true}`, true)
	if rec.Code != 200 {
		t.Fatalf("repeat delete all: %d %s", rec.Code, rec.Body.String())
	}
	if got := m.Snapshot().Revision; got != rev {
		t.Fatalf("empty delete-all bumped revision from %d to %d", rev, got)
	}
	var emptyResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &emptyResp); err != nil || emptyResp["changed"] != float64(0) {
		t.Fatalf("unexpected empty delete-all response: %s", rec.Body.String())
	}
}
