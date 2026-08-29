package meshcore

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The renders, the DSL and the loader are wire-observable formats a
// companion app parses; each golden here is derived by hand from
// RegionMap.cpp / CommonCLI.cpp and pins the byte-exact form. The
// three deliberate divergences (empty name, cycles, what survives a
// reload) each carry their own test.

func TestRegionDefGolden(t *testing.T) {
	// The canonical def walk: the cursor starts at the wildcard,
	// `name` descends, `name|jump` creates then jumps.
	m := NewRegionMap()
	if err := m.ApplyDef("a b c d|b e f"); err != nil {
		t.Fatal(err)
	}
	want := "*^ F\n" +
		" a F\n" +
		"  b F\n" +
		"   c F\n" +
		"    d F\n" +
		"   e F\n" +
		"    f F\n"
	if got := m.ExportTree(); got != want {
		t.Errorf("tree =\n%s\nwant\n%s", got, want)
	}
	// ',' is the same segment separator as '|'.
	m2 := NewRegionMap()
	if err := m2.ApplyDef("a b c d,b e f"); err != nil {
		t.Fatal(err)
	}
	if m2.ExportTree() != want {
		t.Error("',' and '|' rendered different trees")
	}
}

func TestRegionTreeMarks(t *testing.T) {
	m := NewRegionMap()
	a, _ := m.Put("a", 0)
	b, _ := m.Put("#b", a.ID)
	// a stays flood-denied (Put's default), b too; the home mark
	// moves off the wildcard when designated, and '#' never renders.
	m.SetHome(b)
	want := "* F\n" +
		" a\n" +
		"  b^\n"
	if got := m.ExportTree(); got != want {
		t.Errorf("tree =\n%s\nwant\n%s", got, want)
	}
	b.Flags = 0
	m.SetHome(nil)
	want = "*^ F\n" +
		" a\n" +
		"  b F\n"
	if got := m.ExportTree(); got != want {
		t.Errorf("tree =\n%s\nwant\n%s", got, want)
	}
}

func TestRegionPutSemantics(t *testing.T) {
	m := NewRegionMap()
	a, err := m.Put("a", 0)
	if err != nil || a.ID != 1 || a.Flags != RegionDenyFlood {
		t.Fatalf("first put = %+v, %v — a new region starts flood-denied at id 1", a, err)
	}
	b, _ := m.Put("b", a.ID)
	b.Flags = 0

	// Re-parent: same entry, id and flags kept, only the parent moves.
	again, err := m.Put("b", 0)
	if err != nil || again != b || again.ID != b.ID || again.Flags != 0 || again.Parent != 0 {
		t.Errorf("re-parent = %+v, %v", again, err)
	}
	// '#b' and 'b' are one name.
	if r, err := m.Put("#b", a.ID); err != nil || r != b {
		t.Errorf("hash spelling made a second region: %+v, %v", r, err)
	}

	// Self-parent and the indirect cycle both refuse.
	if _, err := m.Put("a", a.ID); !errors.Is(err, ErrRegionBadParent) {
		t.Errorf("self-parent = %v", err)
	}
	c, _ := m.Put("c", b.ID)
	if _, err := m.Put("a", c.ID); !errors.Is(err, ErrRegionBadParent) {
		t.Errorf("cycle a→c→b→a = %v", err)
	}

	// The grammar: no spaces, no '*', no empty name; 31st byte cut.
	for _, bad := range []string{"", "two words", "*", "semi;colon"} {
		if _, err := m.Put(bad, 0); !errors.Is(err, ErrRegionBadName) {
			t.Errorf("Put(%q) = %v", bad, err)
		}
	}
	long, _ := m.Put(strings.Repeat("x", 40), 0)
	if len(long.Name) != 30 {
		t.Errorf("name kept %d bytes, the reference buffer holds 30", len(long.Name))
	}

	// The table bounds at 32 entries, wildcard not counted.
	for i := m.Count(); i < MaxRegionEntries; i++ {
		if _, err := m.Put(fmt.Sprintf("r%02d", i), 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Put("overflow", 0); !errors.Is(err, ErrRegionFull) {
		t.Errorf("entry 33 = %v", err)
	}
}

func TestRegionPrefixResolution(t *testing.T) {
	m := NewRegionMap()
	m.Put("paris", 0)
	m.Put("par", 0)
	m.Put("paris-est", 0)
	// Exact wins outright even when later entries share the prefix…
	if r := m.FindByPrefix("par"); r == nil || r.Name != "par" {
		t.Errorf("exact preference broke: %+v", r)
	}
	// …otherwise the LAST partial match wins, as the reference scans.
	if r := m.FindByPrefix("pari"); r == nil || r.Name != "paris-est" {
		t.Errorf("last-partial rule broke: %+v", r)
	}
	if r := m.FindByPrefix("*"); r == nil || !r.IsWildcard() {
		t.Error("'*' did not resolve to the wildcard")
	}
	if m.FindByPrefix("nowhere") != nil {
		t.Error("an unmatched prefix resolved")
	}
}

func TestRegionRemove(t *testing.T) {
	m := NewRegionMap()
	a, _ := m.Put("a", 0)
	m.Put("b", a.ID)
	m.SetHome(a)

	if err := m.Remove("a"); !errors.Is(err, ErrRegionNotEmpty) {
		t.Errorf("removing a parent = %v", err)
	}
	// The wildcard refuses with the reference's own verdict.
	if err := m.Remove("*"); !errors.Is(err, ErrRegionNotEmpty) {
		t.Errorf("removing the wildcard = %v", err)
	}
	if err := m.Remove("ghost"); !errors.Is(err, ErrRegionNotFound) {
		t.Errorf("removing a ghost = %v", err)
	}
	if err := m.Remove("b"); err != nil {
		t.Fatal(err)
	}
	if err := m.Remove("a"); err != nil {
		t.Fatal(err)
	}
	// The designation dangles and the getter says so.
	if m.Home() != nil {
		t.Error("a removed home region still reported")
	}
	if m.Count() != 0 {
		t.Errorf("count = %d after removing everything", m.Count())
	}
}

func TestRegionExportNames(t *testing.T) {
	m := NewRegionMap()
	a, _ := m.Put("alpha", 0)
	a.Flags = 0
	m.Put("#beta", 0) // stays denied
	g, _ := m.Put("g", 0)
	g.Flags = 0

	// Allowed: wildcard first, bare names, insertion order.
	if got := m.ExportNames(RegionDenyFlood, false, 160); got != "*,alpha,g" {
		t.Errorf("allowed = %q", got)
	}
	// Denied: inverted filter; the wildcard fails it here.
	if got := m.ExportNames(RegionDenyFlood, true, 160); got != "beta" {
		t.Errorf("denied = %q", got)
	}
	// A name that will not fit is skipped, and the walk CONTINUES —
	// shorter names after it still land.
	if got := m.ExportNames(RegionDenyFlood, false, 9); got != "*,g" {
		t.Errorf("budget 9 = %q — alpha should be skipped, g kept", got)
	}
	// Empty result is the empty string; "-none-" belongs to the CLI.
	empty := NewRegionMap()
	empty.Wildcard().Flags = RegionDenyFlood
	if got := empty.ExportNames(RegionDenyFlood, false, 160); got != "" {
		t.Errorf("empty = %q", got)
	}
}

func TestRegionFindMatchAgainstLiveVector(t *testing.T) {
	// The capture's #fr packet must match a region named fr — flat,
	// in insertion order, and only when the mask lets flood through.
	frame, err := hex.DecodeString(frScopeFrameHex)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePacket(frame)
	if err != nil {
		t.Fatal(err)
	}

	m := NewRegionMap()
	m.Put("paris", 0)
	fr, _ := m.Put("fr", 0)

	if m.FindMatch(p, RegionDenyFlood) != nil {
		t.Error("a flood-denied region matched through the mask")
	}
	fr.Flags = 0
	if got := m.FindMatch(p, RegionDenyFlood); got != fr {
		t.Errorf("FindMatch = %+v, want fr", got)
	}
	// With no mask the flags do not gate.
	fr.Flags = RegionDenyFlood
	if got := m.FindMatch(p, 0); got != fr {
		t.Errorf("unmasked FindMatch = %+v, want fr", got)
	}
	// A '$' private region derives no key here and cannot match.
	m2 := NewRegionMap()
	priv, _ := m2.Put("$fr", 0)
	priv.Flags = 0
	if m2.FindMatch(p, RegionDenyFlood) != nil {
		t.Error("a private region matched without a keystore")
	}
	if m2.KeysFor(priv) != nil {
		t.Error("KeysFor derived a key for a '$' region")
	}
	// An unscoped packet matches nothing.
	var plain Packet
	plain.Header = MakeHeader(RouteFlood, PayloadTypeAdvert, PayloadVer1)
	plain.Payload = []byte{1, 2, 3}
	if m.FindMatch(&plain, 0) != nil {
		t.Error("an unscoped packet matched a region")
	}
}

func TestRegionKeysMatchScopeDerivation(t *testing.T) {
	// '#name' and bare 'name' regions listen under the same auto key,
	// the one senders derive.
	m := NewRegionMap()
	hashed, _ := m.Put("#fr", 0)
	bare := &Region{ID: 9, Name: "fr"}
	want := TransportKeyForName("fr")
	if ks := m.KeysFor(hashed); len(ks) != 1 || ks[0] != want {
		t.Errorf("KeysFor(#fr) = %v", ks)
	}
	if ks := m.KeysFor(bare); len(ks) != 1 || ks[0] != want {
		t.Errorf("KeysFor(fr) = %v", ks)
	}
}

func TestRegionDefErrors(t *testing.T) {
	// Each refusal carries the reference's exact wording after
	// "Err - ", and nothing rolls back.
	cases := []struct{ payload, reason string }{
		{"", "empty def"},
		{"   ", "empty def"},
		{"a |x", "empty name"},
		{"a b|", "empty jump"},
		{"a b|zz", "unknown jump: zz"},
		{"a two;words", "put failed: two;words"},
	}
	for _, tc := range cases {
		m := NewRegionMap()
		err := m.ApplyDef(tc.payload)
		var def *RegionDefError
		if !errors.As(err, &def) || def.Reason != tc.reason {
			t.Errorf("ApplyDef(%q) = %v, want reason %q", tc.payload, err, tc.reason)
		}
	}
	// No rollback: the segments before the refusal stay applied.
	m := NewRegionMap()
	_ = m.ApplyDef("a b|zz")
	if m.FindByName("a") == nil || m.FindByName("b") == nil {
		t.Error("a refusal rolled back the earlier segments")
	}
}

func TestRegionLoadRoundTrip(t *testing.T) {
	// dump → load → dump must be the identity: the dump's own '*'
	// line at indent 0 is absorbed, ids and flags carry over by name,
	// and — our divergence — home, default and the wildcard's flags
	// survive the reload.
	m := NewRegionMap()
	if err := m.ApplyDef("eu fr paris|fr lyon|eu us"); err != nil {
		t.Fatal(err)
	}
	lyon := m.FindByName("lyon")
	lyon.Flags = RegionDenyFlood
	m.SetHome(m.FindByName("paris"))
	m.SetDefault(m.FindByName("fr"))
	m.Wildcard().Flags = RegionDenyFlood
	dump := m.ExportTree()

	l := m.StartLoad()
	for line := range strings.SplitSeq(dump, "\n") {
		if line != "" {
			l.Line(line)
		}
	}
	fresh := l.Commit()

	if got := fresh.ExportTree(); got != dump {
		t.Errorf("round-trip =\n%s\nwant\n%s", got, dump)
	}
	if fresh.FindByName("paris").ID != m.FindByName("paris").ID {
		t.Error("ids did not carry over by name")
	}
	if fresh.Home() == nil || fresh.Home().Name != "paris" {
		t.Errorf("home = %+v after reload", fresh.Home())
	}
	if fresh.Default() == nil || fresh.Default().Name != "fr" {
		t.Errorf("default = %+v after reload", fresh.Default())
	}
	if fresh.Wildcard().Flags != RegionDenyFlood {
		t.Error("wildcard flags reset on reload")
	}
	if fresh.NextID() < m.NextID() {
		t.Error("the id allocator went backwards")
	}
}

func TestRegionLoadLineGrammar(t *testing.T) {
	src := NewRegionMap()
	known, _ := src.Put("known", 0) // stays flood-denied in the source

	l := src.StartLoad()
	l.Line("*")               // indent 0: the dump's root, absorbed
	l.Line(" fresh F")        // new, F → flood allowed
	l.Line(" plain")          // new, no F → denied
	l.Line(" known F")        // exists in source: id AND flags carry, F ignored
	l.Line("  nested")        // child of the last level-1 line
	l.Line("        toodeep") // indent 8: dropped
	l.Line(" ")               // no name: dropped (blank is the caller's commit signal)
	l.Line("noindent")        // indent 0 with a name: dropped
	l.Line(" spaced name F")  // name cut at the space; 'F' beyond still seen
	fresh := l.Commit()

	want := "*^ F\n" +
		" fresh F\n" +
		" plain\n" +
		" known\n" +
		"  nested\n" +
		" spaced F\n"
	if got := fresh.ExportTree(); got != want {
		t.Errorf("tree =\n%s\nwant\n%s", got, want)
	}
	if r := fresh.FindByName("known"); r.ID != known.ID || r.Flags != RegionDenyFlood {
		t.Errorf("carry-over = %+v, want id %d flood-denied", r, known.ID)
	}
	if fresh.Count() != 5 {
		t.Errorf("count = %d", fresh.Count())
	}
}

func TestRegionLoadStaleStack(t *testing.T) {
	// The stack is not cleared between branches: after popping back
	// to level 1, a level-3 line attaches under the PREVIOUS branch's
	// level-2 entry. Byte-faithful to the reference's load_stack.
	m := NewRegionMap()
	l := m.StartLoad()
	l.Line(" a")
	l.Line("  b")
	l.Line(" c")
	l.Line("   d") // stack[2] still points at b
	fresh := l.Commit()
	if r := fresh.FindByName("d"); r == nil || r.Parent != fresh.FindByName("b").ID {
		t.Errorf("d = %+v — the stale stack level should adopt it under b", r)
	}
}

func TestRestoreRegionMap(t *testing.T) {
	rows := []Region{
		{ID: 5, Parent: 0, Flags: 0, Name: "eu"},
		{ID: 2, Parent: 5, Flags: RegionDenyFlood, Name: "fr"},
	}
	m, err := RestoreRegionMap(rows, RegionDenyFlood, 3, 2, 5)
	if err != nil {
		t.Fatal(err)
	}
	// next id repaired past the highest stored id, like the file loader.
	if m.NextID() != 6 {
		t.Errorf("next id = %d, want 6", m.NextID())
	}
	if m.Home().Name != "fr" || m.Default().Name != "eu" {
		t.Errorf("designations = %+v / %+v", m.Home(), m.Default())
	}
	if m.Wildcard().Flags != RegionDenyFlood {
		t.Error("wildcard flags lost")
	}

	bad := []struct {
		name string
		rows []Region
	}{
		{"zero id", []Region{{ID: 0, Name: "x"}}},
		{"duplicate id", []Region{{ID: 1, Name: "x"}, {ID: 1, Name: "y"}}},
		{"dangling parent", []Region{{ID: 1, Parent: 9, Name: "x"}}},
		{"cycle", []Region{{ID: 1, Parent: 2, Name: "x"}, {ID: 2, Parent: 1, Name: "y"}}},
		{"bad name", []Region{{ID: 1, Name: "two words"}}},
	}
	for _, tc := range bad {
		if _, err := RestoreRegionMap(tc.rows, 0, 1, 0, 0); !errors.Is(err, ErrRegionRestore) {
			t.Errorf("%s = %v", tc.name, err)
		}
	}
	if _, err := RestoreRegionMap(make([]Region, 33), 0, 1, 0, 0); !errors.Is(err, ErrRegionRestore) {
		t.Error("an oversized table restored")
	}
}

func TestRegionPutRobustnessDivergences(t *testing.T) {
	// A parent that names no entry is refused — the reference lets it
	// through and loses the subtree from every export.
	m := NewRegionMap()
	if _, err := m.Put("orphan", 99); !errors.Is(err, ErrRegionBadParent) {
		t.Errorf("absent parent = %v", err)
	}
	// The id allocator walks past zero and past ids still in use, so
	// a wrapped cursor cannot mint the wildcard or a duplicate.
	m2 := NewRegionMap()
	keeper, _ := m2.Put("keeper", 0) // takes id 1
	m2.nextID = 65535
	a, err := m2.Put("a", 0)
	if err != nil || a.ID != 65535 {
		t.Fatalf("a = %+v, %v", a, err)
	}
	b, err := m2.Put("b", 0) // cursor wrapped: must skip 0 AND keeper's 1
	if err != nil || b.ID == 0 || b.ID == keeper.ID || b.ID == a.ID {
		t.Fatalf("b = %+v, %v — the wrap minted a taken id", b, err)
	}
}

func TestRestoreRefusesDuplicateNames(t *testing.T) {
	rows := []Region{
		{ID: 1, Name: "fr"},
		{ID: 2, Name: "#fr"}, // the same identity in its other spelling
	}
	if _, err := RestoreRegionMap(rows, 0, 3, 0, 0); !errors.Is(err, ErrRegionRestore) {
		t.Errorf("duplicate names restored: %v", err)
	}
}

func TestRegionKeysFollowTheFullSpelling(t *testing.T) {
	// The reference hashes the stored spelling with one '#' ensured at
	// the front — nothing more: "fr" and "#fr" are one key, but "##x"
	// keys from "##x", never from "#x". Deriving from the bare name
	// silently gave a region another region's identity.
	m := NewRegionMap()
	cases := []struct{ name, canonical string }{
		{"fr", "#fr"},
		{"#fr", "#fr"},
		{"#", "#"},
		{"##x", "##x"},
		{"###x", "###x"},
		{"#$secret", "#$secret"},
	}
	for _, c := range cases {
		r, err := m.Put(c.name, 0)
		if err != nil {
			t.Fatalf("Put(%q): %v", c.name, err)
		}
		ks := m.KeysFor(r)
		if len(ks) != 1 || ks[0] != TransportKeyForName(c.canonical) {
			t.Errorf("KeysFor(%q) does not hash %q", c.name, c.canonical)
		}
	}
	// The pairs the one-hash equivalence separates: ##x and #x are
	// two regions with two keys.
	x, err := m.Put("#x", 0)
	if err != nil {
		t.Fatalf("Put(#x): %v", err)
	}
	xx := m.FindByName("##x")
	if xx == nil || xx == x {
		t.Fatal("##x and #x collapsed into one region")
	}
	if m.KeysFor(xx)[0] == m.KeysFor(x)[0] {
		t.Error("##x and #x derived one key")
	}
}
