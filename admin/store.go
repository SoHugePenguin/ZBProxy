package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

type policy struct {
	enabled        bool
	names          map[string]string
	keys           []string
	registered     map[string]string
	registeredKeys []string
}

type diskPolicy struct {
	Enabled           bool     `json:"enabled"`
	Players           []string `json:"players"`
	RegisteredPlayers []string `json:"registered_players"`
}

// Store publishes immutable snapshots. Login checks do one atomic load and
// one map lookup; disk I/O only happens when an administrator writes.
// Keys are kept in insertion order (oldest -> newest) so listings can present
// the most recently added players first across restarts.
type Store struct {
	path    string
	write   sync.Mutex
	current atomic.Pointer[policy]
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path}
	p := &policy{names: make(map[string]string), registered: make(map[string]string)}
	data, err := os.ReadFile(path)
	if err == nil {
		var disk diskPolicy
		if err = json.Unmarshal(data, &disk); err != nil {
			return nil, fmt.Errorf("read whitelist: %w", err)
		}
		p.enabled = disk.Enabled
		// Old files used one list for both registration and access. Preserve access.
		if disk.RegisteredPlayers == nil {
			disk.RegisteredPlayers = disk.Players
		}
		for _, name := range disk.RegisteredPlayers {
			if !validName(name) {
				return nil, fmt.Errorf("invalid registered Minecraft name: %q", name)
			}
			key := strings.ToLower(name)
			if _, exists := p.registered[key]; !exists {
				p.registeredKeys = append(p.registeredKeys, key)
			}
			p.registered[key] = name
		}
		for _, name := range disk.Players {
			if !validName(name) {
				return nil, fmt.Errorf("invalid Minecraft name in whitelist: %q", name)
			}
			key := strings.ToLower(name)
			if _, ok := p.registered[key]; !ok {
				return nil, fmt.Errorf("whitelisted player is not registered: %q", name)
			}
			if _, exists := p.names[key]; !exists {
				p.keys = append(p.keys, key)
			}
			p.names[key] = name
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s.current.Store(p)
	return s, nil
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 16 {
		return false
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func filterKeys(keys []string, keep map[string]string) []string {
	out := make([]string, 0, len(keep))
	for _, key := range keys {
		if _, ok := keep[key]; ok {
			out = append(out, key)
		}
	}
	return out
}

func (s *Store) AllowPlayer(name string) bool {
	p := s.current.Load()
	if !p.enabled {
		return true
	}
	_, found := p.names[strings.ToLower(name)]
	return found
}

// AllRegisteredPlayers returns all registered player names ordered newest-first.
func (s *Store) AllRegisteredPlayers() []string {
	p := s.current.Load()
	out := make([]string, 0, len(p.registeredKeys))
	for i := len(p.registeredKeys) - 1; i >= 0; i-- {
		out = append(out, p.registered[p.registeredKeys[i]])
	}
	return out
}

// Update commits to disk before publishing. A failed save leaves the active
// whitelist unchanged. There is no player-count quota.
func (s *Store) Update(enabled *bool, add, remove []string) (int, error) {
	return s.update(false, enabled, add, remove)
}

func (s *Store) UpdatePlayers(add, remove []string) (int, error) {
	return s.update(true, nil, add, remove)
}

type inputError struct{ message string }

func (e *inputError) Error() string { return e.message }

func (s *Store) update(registry bool, enabled *bool, add, remove []string) (int, error) {
	for _, names := range [][]string{add, remove} {
		for _, name := range names {
			if !validName(name) {
				return 0, &inputError{fmt.Sprintf("玩家名 %q 无效：只允许 1–16 位英文字母、数字和下划线", name)}
			}
		}
	}
	s.write.Lock()
	defer s.write.Unlock()
	old := s.current.Load()
	next := &policy{
		enabled:        old.enabled,
		names:          make(map[string]string, len(old.names)+len(add)),
		keys:           append([]string(nil), old.keys...),
		registered:     make(map[string]string, len(old.registered)+len(add)),
		registeredKeys: append([]string(nil), old.registeredKeys...),
	}
	for key, name := range old.registered {
		next.registered[key] = name
	}
	if !registry {
		for _, name := range add {
			if _, ok := next.registered[strings.ToLower(name)]; !ok {
				return 0, &inputError{fmt.Sprintf("玩家 %s 尚未收录，请先在玩家收录中添加", name)}
			}
		}
	}
	for key, name := range old.names {
		next.names[key] = name
	}
	changed := 0
	if enabled != nil && *enabled != next.enabled {
		next.enabled = *enabled
		changed++
	}
	target := next.names
	targetKeys := &next.keys
	if registry {
		target = next.registered
		targetKeys = &next.registeredKeys
	}
	for _, name := range add {
		key := strings.ToLower(name)
		if _, exists := target[key]; !exists {
			target[key] = name
			*targetKeys = append(*targetKeys, key)
			changed++
		}
	}
	removed := false
	for _, name := range remove {
		key := strings.ToLower(name)
		if _, exists := target[key]; exists {
			delete(target, key)
			if registry {
				delete(next.names, key)
			}
			removed = true
			changed++
		}
	}
	if changed == 0 {
		return 0, nil
	}
	if removed {
		next.keys = filterKeys(next.keys, next.names)
		next.registeredKeys = filterKeys(next.registeredKeys, next.registered)
	}
	players := make([]string, 0, len(next.keys))
	for _, key := range next.keys {
		players = append(players, next.names[key])
	}
	registered := make([]string, 0, len(next.registeredKeys))
	for _, key := range next.registeredKeys {
		registered = append(registered, next.registered[key])
	}
	data, err := json.Marshal(diskPolicy{Enabled: next.enabled, Players: players, RegisteredPlayers: registered})
	if err != nil {
		return 0, err
	}
	if err = saveAtomic(s.path, data); err != nil {
		return 0, err
	}
	s.current.Store(next)
	return changed, nil
}

func saveAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".zbproxy-whitelist-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type Page struct {
	Enabled     bool     `json:"enabled"`
	Total       int      `json:"total"`
	Matched     int      `json:"matched"`
	Page        int      `json:"page"`
	Pages       int      `json:"pages"`
	Players     []string `json:"players"`
	Whitelisted []string `json:"whitelisted"`
}

func (s *Store) List(query string, page int) Page        { return s.list(query, page, false, nil) }
func (s *Store) ListPlayers(query string, page int) Page { return s.list(query, page, true, nil) }

// ListPlayersForWhitelist places players not yet in the whitelist first (newest first)
// and already-whitelisted players at the end.
func (s *Store) ListPlayersForWhitelist(query string, page int) Page {
	p := s.current.Load()
	return listFromPolicy(p, query, page, true, func(key string) bool {
		_, ok := p.names[key]
		return ok
	})
}

// ListPlayersPrioritized places selectable players first (newest first) and
// players for which unavailable(lowerKey) is true at the end.
func (s *Store) ListPlayersPrioritized(query string, page int, unavailable func(lowerKey string) bool) Page {
	return s.list(query, page, true, unavailable)
}

func (s *Store) list(query string, page int, registry bool, unavailable func(lowerKey string) bool) Page {
	return listFromPolicy(s.current.Load(), query, page, registry, unavailable)
}

func listFromPolicy(p *policy, query string, page int, registry bool, unavailable func(lowerKey string) bool) Page {
	const pageSize = 50
	names, keys := p.names, p.keys
	if registry {
		names = p.registered
		keys = p.registeredKeys
	}
	query = strings.ToLower(query)
	available := make([]string, 0)
	disabled := make([]string, 0)
	for i := len(keys) - 1; i >= 0; i-- {
		key := keys[i]
		if !strings.Contains(key, query) {
			continue
		}
		if unavailable != nil && unavailable(key) {
			disabled = append(disabled, key)
		} else {
			available = append(available, key)
		}
	}
	matched := append(available, disabled...)
	pages := (len(matched) + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	if page < 1 {
		page = 1
	}
	result := Page{Enabled: p.enabled, Total: len(names), Matched: len(matched), Page: page, Pages: pages, Players: []string{}, Whitelisted: []string{}}
	for i := (page - 1) * pageSize; i < len(matched) && i < page*pageSize; i++ {
		key := matched[i]
		result.Players = append(result.Players, names[key])
		if _, ok := p.names[key]; ok {
			result.Whitelisted = append(result.Whitelisted, names[key])
		}
	}
	return result
}
