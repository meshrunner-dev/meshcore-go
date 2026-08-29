package meshcore

// Regions are the administrative model around transport scopes: a
// region IS a named scope, plus a place in a hierarchy, a flood
// policy flag, and a slot in the two designations a node carries (its
// home region, and the default region its own traffic is scoped to).
// The hierarchy is administration and display only — the wire match
// is flat on both sides: every region derives its own transport key,
// and a packet either carries that key's code or it does not.
//
// Reference: MeshCore src/helpers/RegionMap.{h,cpp}, and the region
// grammar of src/helpers/CommonCLI.cpp. The renders (tree, name CSV),
// the def DSL and the load-line grammar are wire-observable formats
// and are kept byte-faithful; three divergences of pure robustness
// are called out where they live: an empty name is refused, a parent
// cycle is refused, and a reload preserves the home/default
// designations and the wildcard's flags instead of silently dropping
// them.

import (
	"errors"
	"strings"
)

// MaxRegionEntries bounds the table, wildcard excluded
// (MAX_REGION_ENTRIES).
const MaxRegionEntries = 32

// maxRegionName is what fits in the reference's char name[31].
const maxRegionName = 30

// regionLoadDepth bounds the loader's indent stack (load_stack[8]):
// a line may be indented 1..7 levels.
const regionLoadDepth = 8

// RegionFlags is a region's policy bits.
type RegionFlags uint8

const (
	// RegionDenyFlood excludes the region from flood forwarding.
	RegionDenyFlood RegionFlags = 0x01
	// RegionDenyDirect is reserved upstream and never set.
	RegionDenyDirect RegionFlags = 0x02
)

var (
	// ErrRegionBadName — the name is empty or holds a character the
	// grammar excludes. (The reference lets an empty name through and
	// creates a nameless region; refusing it is a deliberate
	// robustness divergence.)
	ErrRegionBadName = errors.New("meshcore: region name has illegal characters")
	// ErrRegionBadParent — the parent is the region itself, or one of
	// its own descendants. (The reference only catches the direct
	// self-parent; refusing the indirect cycle too is a deliberate
	// robustness divergence — a cycle would detach a whole subtree
	// from every export.)
	ErrRegionBadParent = errors.New("meshcore: region cannot be its own ancestor")
	// ErrRegionFull — the table already holds MaxRegionEntries.
	ErrRegionFull = errors.New("meshcore: region table is full")
	// ErrRegionNotFound — no region has that exact name.
	ErrRegionNotFound = errors.New("meshcore: region not found")
	// ErrRegionNotEmpty — the region still has children — and the
	// wildcard, which is refused with this same verdict, exactly as
	// the reference answers "Err - not empty" to `region remove *`.
	ErrRegionNotEmpty = errors.New("meshcore: region has child regions")
	// ErrRegionRestore — stored region rows do not describe a sound
	// table (duplicate id, dangling parent, cycle, bad name).
	ErrRegionRestore = errors.New("meshcore: stored region table is not sound")
)

// RegionDefError is a refusal from the def DSL. Reason is the exact
// text the reference appends after "Err - ", so a CLI can reproduce
// its replies verbatim.
type RegionDefError struct{ Reason string }

func (e *RegionDefError) Error() string { return "meshcore: region def: " + e.Reason }

// Region is one entry: RegionEntry{id, parent, flags, name[31]}. The
// name is stored as given — a '#' or '$' prefix included — truncated
// to what the reference's buffer holds. ID 0 is the wildcard and
// never appears in the table. Flags is exported mutable on purpose:
// allowf/denyf are, in the reference, a direct write to the entry.
type Region struct {
	ID     uint16
	Parent uint16
	Flags  RegionFlags
	Name   string
}

// IsWildcard reports whether this is the root region.
func (r *Region) IsWildcard() bool { return r.ID == 0 }

// BareName is the display and CSV form: the name without its '#'
// (skip_hash — a '$' prefix stays, as upstream).
func (r *Region) BareName() string { return strings.TrimPrefix(r.Name, "#") }

// isRegionNameChar is the reference's is_name_char: '-', '$', '#',
// digits, and every byte from 'A' up — which admits all letters and
// the bytes of any accented UTF-8 sequence.
func isRegionNameChar(c byte) bool {
	return c == '-' || c == '$' || c == '#' || (c >= '0' && c <= '9') || c >= 'A'
}

// RegionMap holds the table, the wildcard, and the node's
// designations. Insertion order is load-bearing: every export and
// every match walks it, so two nodes loaded from the same dump render
// the same tree.
type RegionMap struct {
	entries   []*Region
	wildcard  Region
	nextID    uint16
	homeID    uint16
	defaultID uint16
	// keys caches each region's auto transport key by bare name — a
	// name never changes once put, so the cache never invalidates.
	// (The reference caches by id and forgets to invalidate on
	// rename; caching by the immutable name sidesteps that.)
	keys map[string]TransportKey
}

// NewRegionMap is an empty table: just the wildcard, flags clear,
// next id 1, no home, no default.
func NewRegionMap() *RegionMap {
	return &RegionMap{nextID: 1, wildcard: Region{Name: "*"}}
}

// RestoreRegionMap rebuilds a map from persisted rows, in their
// stored order. It applies the same next-id repair the reference's
// file loader does, and — beyond the reference — refuses a table
// that is not sound: duplicate or zero ids, bad names, a parent that
// names no entry, or a cycle.
func RestoreRegionMap(entries []Region, wildcardFlags RegionFlags,
	nextID, homeID, defaultID uint16,
) (*RegionMap, error) {
	if len(entries) > MaxRegionEntries {
		return nil, ErrRegionRestore
	}
	m := NewRegionMap()
	m.wildcard.Flags = wildcardFlags
	m.nextID = nextID
	m.homeID, m.defaultID = homeID, defaultID
	ids := make(map[uint16]bool, len(entries))
	names := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.ID == 0 || ids[e.ID] || !soundRegionName(e.Name) {
			return nil, ErrRegionRestore
		}
		// Names are identities too: every finder answers by name, and
		// two entries sharing one — however distinct their ids — make
		// every lookup ambiguous.
		bare := strings.TrimPrefix(e.Name, "#")
		if names[bare] {
			return nil, ErrRegionRestore
		}
		names[bare] = true
		ids[e.ID] = true
		r := e
		m.entries = append(m.entries, &r)
		if r.ID >= m.nextID {
			m.nextID = r.ID + 1
		}
	}
	for _, r := range m.entries {
		// Walk to the root: a dangling parent or a cycle both surface
		// here, and a cycle cannot be longer than the table.
		for p, hops := r.Parent, 0; p != 0; hops++ {
			if p == r.ID || hops > len(m.entries) {
				return nil, ErrRegionRestore
			}
			parent := m.FindByID(p)
			if parent == nil {
				return nil, ErrRegionRestore
			}
			p = parent.Parent
		}
	}
	return m, nil
}

func soundRegionName(name string) bool {
	if name == "" || len(name) > maxRegionName {
		return false
	}
	for i := range len(name) {
		if !isRegionNameChar(name[i]) {
			return false
		}
	}
	return true
}

// Count is the number of entries, wildcard excluded.
func (m *RegionMap) Count() int { return len(m.entries) }

// Entries copies the table in insertion order — the persistence and
// snapshot view. Mutations go through the live pointers the finders
// return.
func (m *RegionMap) Entries() []Region {
	out := make([]Region, len(m.entries))
	for i, r := range m.entries {
		out[i] = *r
	}
	return out
}

// Wildcard is the root region; its Flags are the unscoped-traffic
// policy.
func (m *RegionMap) Wildcard() *Region { return &m.wildcard }

// NextID exposes the allocator's cursor for persistence.
func (m *RegionMap) NextID() uint16 { return m.nextID }

// HomeID exposes the home designation for persistence; 0 means the
// wildcard.
func (m *RegionMap) HomeID() uint16 { return m.homeID }

// DefaultID exposes the default designation for persistence; 0 means
// none.
func (m *RegionMap) DefaultID() uint16 { return m.defaultID }

// Home is the designated home region. Id 0 designates the wildcard;
// a designation left dangling by a removal reports nil, exactly as
// the reference's getHomeRegion can.
func (m *RegionMap) Home() *Region { return m.FindByID(m.homeID) }

// SetHome designates the home region; nil resets to the wildcard.
func (m *RegionMap) SetHome(r *Region) {
	if r == nil {
		m.homeID = 0
	} else {
		m.homeID = r.ID
	}
}

// Default is the region the node's own traffic is scoped to, nil when
// none is designated (or the designation dangles).
func (m *RegionMap) Default() *Region {
	if m.defaultID == 0 {
		return nil
	}
	return m.FindByID(m.defaultID)
}

// SetDefault designates the default region; nil clears it.
func (m *RegionMap) SetDefault(r *Region) {
	if r == nil {
		m.defaultID = 0
	} else {
		m.defaultID = r.ID
	}
}

// FindByName finds by exact name; "*" names the wildcard, and a '#'
// is ignored on both sides of the comparison.
func (m *RegionMap) FindByName(name string) *Region {
	if name == "*" {
		return &m.wildcard
	}
	name = strings.TrimPrefix(name, "#")
	for _, r := range m.entries {
		if r.BareName() == name {
			return r
		}
	}
	return nil
}

// FindByPrefix resolves the abbreviated form every verb except
// `remove` accepts: an exact match wins outright, otherwise the LAST
// entry the prefix matches — both quirks of the reference that a
// companion app may have learned to rely on.
func (m *RegionMap) FindByPrefix(prefix string) *Region {
	if prefix == "*" {
		return &m.wildcard
	}
	prefix = strings.TrimPrefix(prefix, "#")
	var partial *Region
	for _, r := range m.entries {
		bare := r.BareName()
		if bare == prefix {
			return r
		}
		if strings.HasPrefix(bare, prefix) {
			partial = r
		}
	}
	return partial
}

// FindByID finds by id; 0 is the wildcard.
func (m *RegionMap) FindByID(id uint16) *Region {
	if id == 0 {
		return &m.wildcard
	}
	for _, r := range m.entries {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// Put creates a region under parentID, or — when the name already
// exists — re-parents the existing entry, keeping its id and flags.
// A new entry starts with flood denied, as the reference's putRegion
// does; every CLI path then clears the flags itself. The parent must
// not be the region or any of its descendants.
func (m *RegionMap) Put(name string, parentID uint16) (*Region, error) {
	return m.put(name, parentID, 0)
}

// Remove deletes a region by its exact name. A region with children
// refuses — children go first — and so does the wildcard, with the
// same verdict the reference gives it. A dangling home or default
// designation is left as the reference leaves it: the getters report
// it honestly.
func (m *RegionMap) Remove(name string) error {
	r := m.FindByName(name)
	if r == nil {
		return ErrRegionNotFound
	}
	if r.ID == 0 {
		return ErrRegionNotEmpty
	}
	for _, e := range m.entries {
		if e.Parent == r.ID {
			return ErrRegionNotEmpty
		}
	}
	for i, e := range m.entries {
		if e == r {
			m.entries = append(m.entries[:i], m.entries[i+1:]...)
			return nil
		}
	}
	return ErrRegionNotFound
}

// KeysFor derives the transport keys a region listens under: one auto
// key for a '#' or bare name, none for a '$' private region — the
// external keystore those use is not implemented here, matching the
// rest of this library.
func (m *RegionMap) KeysFor(r *Region) []TransportKey {
	k, ok := m.keyFor(r)
	if !ok {
		return nil
	}
	return []TransportKey{k}
}

// FindMatch is the forwarding decision: the first entry, in insertion
// order, whose mask bits are clear and whose key's code the packet
// carries. The wildcard is not consulted — an unscoped packet is the
// wildcard's business, and it never carries a code. The hierarchy
// plays no part: the match is flat, as it is in the reference.
func (m *RegionMap) FindMatch(p *Packet, mask RegionFlags) *Region {
	if !p.HasTransportCodes() {
		return nil
	}
	for _, r := range m.entries {
		if r.Flags&mask != 0 {
			continue
		}
		if k, ok := m.keyFor(r); ok && p.TransportCodes[0] == k.Code(p) {
			return r
		}
	}
	return nil
}

// ExportTree renders the hierarchy the way `region` prints it: depth
// in single spaces, the bare name, '^' glued on the home region (the
// wildcard wears it while no home is set), and " F" on every region
// whose flood is allowed. Pre-order, children in insertion order.
func (m *RegionMap) ExportTree() string {
	var b strings.Builder
	m.exportSubtree(&b, 0, &m.wildcard)
	return b.String()
}

// ExportNames renders the CSV `region list` and the anonymous regions
// answer use: '*' first when the wildcard passes the filter, then the
// bare names in insertion order. mask selects on flags — clear bits
// pass, invert flips the test. An entry that would overflow max is
// skipped, not truncated, and the walk continues: the reference keeps
// looking for shorter names that still fit.
func (m *RegionMap) ExportNames(mask RegionFlags, invert bool, budget int) string {
	match := func(f RegionFlags) bool {
		if invert {
			return f&mask != 0
		}
		return f&mask == 0
	}
	var b []byte
	if match(m.wildcard.Flags) && budget > 3 {
		b = append(b, '*', ',')
	}
	for _, r := range m.entries {
		if !match(r.Flags) {
			continue
		}
		bare := r.BareName()
		if len(b)+len(bare)+2 < budget {
			b = append(b, bare...)
			b = append(b, ',')
		}
	}
	if len(b) > 0 {
		b = b[:len(b)-1]
	}
	return string(b)
}

// ApplyDef runs the `region def` DSL: space-separated segments, a
// cursor starting at the wildcard. `name` creates (or re-parents)
// under the cursor and descends into it; `name|jump` or `name,jump`
// creates, then moves the cursor to the region the jump prefix
// resolves to. Every touched region has its flags cleared. There is
// no rollback: a refusal mid-way leaves the earlier segments applied,
// exactly as the reference does; the caller renders the tree (or the
// error) afterwards.
func (m *RegionMap) ApplyDef(payload string) error {
	payload = strings.Trim(payload, " ")
	if payload == "" {
		return &RegionDefError{Reason: "empty def"}
	}
	cursor := &m.wildcard
	for tok := range strings.SplitSeq(payload, " ") {
		if tok == "" {
			continue
		}
		name, jump, hasJump := cutNameJump(tok)
		if name == "" {
			return &RegionDefError{Reason: "empty name"}
		}
		if hasJump && jump == "" {
			return &RegionDefError{Reason: "empty jump"}
		}
		r, err := m.Put(name, cursor.ID)
		if err != nil {
			return &RegionDefError{Reason: "put failed: " + name}
		}
		r.Flags = 0
		if hasJump {
			j := m.FindByPrefix(jump)
			if j == nil {
				return &RegionDefError{Reason: "unknown jump: " + jump}
			}
			cursor = j
		} else {
			cursor = r
		}
	}
	return nil
}

// cutNameJump splits a def segment at its first '|' or ','.
func cutNameJump(tok string) (string, string, bool) {
	if i := strings.IndexAny(tok, "|,"); i >= 0 {
		return tok[:i], strings.Trim(tok[i+1:], " "), true
	}
	return tok, "", false
}

// RegionLoader stages a `region load`: lines accumulate into a fresh
// table, and nothing touches the live map until Commit. The staging
// keeps the source's next id, so an id freed mid-load is not reissued
// to a different name (resetFrom).
type RegionLoader struct {
	src   *RegionMap
	temp  *RegionMap
	stack [regionLoadDepth]*Region
}

// StartLoad opens a staging table against this map. Divergence,
// deliberate: the wildcard's flags carry into the staging — the
// reference silently resets them to allow-all on commit.
func (m *RegionMap) StartLoad() *RegionLoader {
	temp := NewRegionMap()
	temp.nextID = m.nextID
	temp.wildcard.Flags = m.wildcard.Flags
	l := &RegionLoader{src: m, temp: temp}
	l.stack[0] = &temp.wildcard
	return l
}

func (m *RegionMap) put(name string, parentID, id uint16) (*Region, error) {
	if name == "" {
		return nil, ErrRegionBadName
	}
	for i := range len(name) {
		if !isRegionNameChar(name[i]) {
			return nil, ErrRegionBadName
		}
	}
	if len(name) > maxRegionName {
		name = name[:maxRegionName]
	}
	if parentID != 0 && m.FindByID(parentID) == nil {
		// The reference does not check; an orphan parent would detach
		// the entry from every export and refuse the next restore — a
		// robustness divergence, deliberate.
		return nil, ErrRegionBadParent
	}
	if r := m.FindByName(name); r != nil {
		if r.ID == parentID || m.descends(parentID, r.ID) {
			return nil, ErrRegionBadParent
		}
		r.Parent = parentID
		return r, nil
	}
	if len(m.entries) >= MaxRegionEntries {
		return nil, ErrRegionFull
	}
	if id == 0 {
		// The allocator skips zero — the wildcard's id — and anything
		// still in use: a uint16 cursor that wrapped after enough
		// put/remove cycles would otherwise mint the wildcard, or a
		// duplicate the next restore refuses. The table holds at most
		// 32 entries, so the walk always lands.
		for m.nextID == 0 || m.FindByID(m.nextID) != nil {
			m.nextID++
		}
		id = m.nextID
		m.nextID++
	}
	r := &Region{ID: id, Parent: parentID, Flags: RegionDenyFlood, Name: name}
	m.entries = append(m.entries, r)
	return r, nil
}

// descends reports whether id sits somewhere under ancestor.
func (m *RegionMap) descends(id, ancestor uint16) bool {
	for hops := 0; id != 0 && hops <= len(m.entries); hops++ {
		if id == ancestor {
			return true
		}
		p := m.FindByID(id)
		if p == nil {
			return false
		}
		id = p.Parent
	}
	return false
}

func (m *RegionMap) keyFor(r *Region) (TransportKey, bool) {
	if strings.HasPrefix(r.Name, "$") {
		return TransportKey{}, false
	}
	// The key derives from the FULL stored spelling, exactly as the
	// reference hashes it: "##x" is keyed from "##x", where deriving
	// from the bare name would silently key it from "#x" — another
	// region's identity. TransportKeyForName already collapses the
	// one-hash equivalence ("fr" and "#fr" are one key), and only
	// that one.
	if k, ok := m.keys[r.Name]; ok {
		return k, true
	}
	if m.keys == nil {
		m.keys = make(map[string]TransportKey)
	}
	k := TransportKeyForName(r.Name)
	m.keys[r.Name] = k
	return k, true
}

func (m *RegionMap) exportSubtree(b *strings.Builder, depth int, r *Region) {
	for range depth {
		b.WriteByte(' ')
	}
	b.WriteString(r.BareName())
	if r.ID == m.homeID {
		b.WriteByte('^')
	}
	if r.Flags&RegionDenyFlood == 0 {
		b.WriteString(" F")
	}
	b.WriteByte('\n')
	for _, c := range m.entries {
		if c.Parent == r.ID && c != r {
			m.exportSubtree(b, depth+1, c)
		}
	}
}

// Line feeds one dump line: indent in single spaces (the level), a
// name cut at the first byte outside the name grammar, and an
// optional 'F' anywhere after it for flood allowed. A region already
// in the SOURCE map carries its id and flags over, F ignored. Lines
// at indent 0 (the dump's own '*' line), deeper than the stack, with
// no name, or under a level never seen are dropped in silence —
// byte-faithful to the reference, which answers nothing either way.
//
// One repair, deliberate: the dump glues '^' onto the home region's
// name, and '^' is itself a legal name byte — read literally, a dump
// with a home set corrupts the one region it marks into "name^" on
// reload. A single trailing '^' is therefore stripped; the mark is a
// designation, not a name, and Commit re-attaches the designation by
// name.
func (l *RegionLoader) Line(line string) {
	indent := 0
	for indent < len(line) && line[indent] == ' ' {
		indent++
	}
	rest := line[indent:]
	n := 0
	for n < len(rest) && isRegionNameChar(rest[n]) {
		n++
	}
	name := strings.TrimSuffix(rest[:n], "^")
	allow := n < len(rest) && strings.ContainsRune(rest[n+1:], 'F')
	if indent < 1 || indent >= regionLoadDepth || name == "" {
		return
	}
	parent := l.stack[indent-1]
	if parent == nil {
		return
	}
	var id uint16
	flags := RegionDenyFlood
	if old := l.src.FindByName(name); old != nil {
		id, flags = old.ID, old.Flags
	} else if allow {
		flags = 0
	}
	r, err := l.temp.put(name, parent.ID, id)
	if err != nil {
		return
	}
	r.Flags = flags
	l.stack[indent] = r
}

// Commit returns the staged table as the new map. Divergence,
// deliberate: the home and default designations follow their region
// BY NAME into the new table when it still holds one — the reference
// loses both on every load. A designation whose name did not survive
// resets (home to the wildcard, default to none). The caller swaps
// the returned map in and re-derives whatever it cached.
func (l *RegionLoader) Commit() *RegionMap {
	if h := l.src.Home(); h != nil && h.ID != 0 {
		if nh := l.temp.FindByName(h.Name); nh != nil {
			l.temp.homeID = nh.ID
		}
	}
	if d := l.src.Default(); d != nil {
		if nd := l.temp.FindByName(d.Name); nd != nil {
			l.temp.defaultID = nd.ID
		}
	}
	return l.temp
}
