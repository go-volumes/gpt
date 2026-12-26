package gpt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"testing"
)

// memDisk is an in-memory device that can fail or tear a write.
type memDisk struct {
	b  []byte
	ss int

	writes   int // WriteAt calls so far
	failAt   int // 1-based call that fails; 0 for none
	torn     int // sectors of the failing write that reach the disk
	reads    int
	failRead int // 1-based ReadAt that fails; 0 for none
	syncErr  error
	syncs    int
}

func (d *memDisk) ReadAt(p []byte, off int64) (int, error) {
	if len(p)%d.ss != 0 || off%int64(d.ss) != 0 {
		return 0, errors.New("unaligned read")
	}
	d.reads++
	if d.reads == d.failRead || off > int64(len(d.b)) {
		return 0, io.ErrClosedPipe
	}
	n := copy(p, d.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (d *memDisk) WriteAt(p []byte, off int64) (int, error) {
	d.writes++
	if d.writes == d.failAt {
		copy(d.b[off:], p[:d.torn*d.ss])
		return d.torn * d.ss, io.ErrClosedPipe
	}
	return copy(d.b[off:], p), nil
}

func (d *memDisk) Sync() error { d.syncs++; return d.syncErr }

func (d *memDisk) clone() *memDisk { return &memDisk{b: bytes.Clone(d.b), ss: d.ss} }

func (d *memDisk) sector(lba uint64) []byte { return d.b[lba*uint64(d.ss):][:d.ss] }

func (d *memDisk) end() uint64 { return uint64(len(d.b)/d.ss) - 1 }

// enlarge appends n zeroed sectors.
func (d *memDisk) enlarge(n int) { d.b = append(d.b, make([]byte, n*d.ss)...) }

type part struct {
	slot        int
	first, last uint64
}

const testEntries = 32

// newGPTDisk builds a disk of the given size with a protective MBR, both
// headers and both arrays.
func newGPTDisk(ss, sectors int, parts ...part) *memDisk {
	d := &memDisk{b: make([]byte, ss*sectors), ss: ss}
	end := uint64(sectors - 1)
	mbr := d.sector(0)
	for i := range mbr[:440] {
		mbr[i] = byte(i + 1) // boot code that must survive
	}
	copy(mbr[440:], "sig\x00")
	mbr[510], mbr[511] = 0x55, 0xAA
	setMBR(mbr, 0, 0xEE, 1, uint32(end))

	n := uint64((testEntries*128 + ss - 1) / ss)
	array := make([]byte, n*uint64(ss))
	for _, p := range parts {
		e := array[p.slot*128:]
		for i := range 16 {
			e[i], e[16+i] = byte(0x10+p.slot), byte(0x80+p.slot*16+i)
		}
		binary.LittleEndian.PutUint64(e[32:], p.first)
		binary.LittleEndian.PutUint64(e[40:], p.last)
		binary.LittleEndian.PutUint64(e[48:], 1<<60|uint64(p.slot))
		copy(e[56:128], "n\x00a\x00m\x00e\x00")
	}
	h := make([]byte, ss)
	copy(h, headerSig)
	le := binary.LittleEndian
	le.PutUint32(h[8:], headerRevision)
	le.PutUint32(h[12:], headerSize)
	le.PutUint64(h[40:], 2+n)
	le.PutUint64(h[48:], end-n-1)
	copy(h[56:72], "disk-guid-123456")
	le.PutUint32(h[80:], testEntries)
	le.PutUint32(h[84:], 128)
	le.PutUint32(h[88:], crc32.ChecksumIEEE(array[:testEntries*128]))
	put := func(my, alt, entries uint64) {
		copy(d.b[entries*uint64(ss):], array)
		s := d.sector(my)
		copy(s, h)
		le.PutUint64(s[24:], my)
		le.PutUint64(s[32:], alt)
		le.PutUint64(s[72:], entries)
		reseal(s)
	}
	put(1, end, 2)
	put(end, 1, end-n)
	return d
}

func setMBR(mbr []byte, slot int, typ byte, start, size uint32) {
	e := mbr[446+16*slot:]
	e[4] = typ
	binary.LittleEndian.PutUint32(e[8:], start)
	binary.LittleEndian.PutUint32(e[12:], size)
}

// reseal recomputes a header's CRC.
func reseal(s []byte) {
	size := binary.LittleEndian.Uint32(s[12:])
	if size < headerSize || size > uint32(len(s)) {
		return
	}
	binary.LittleEndian.PutUint32(s[16:], headerCRC(s, size))
}

// edit changes the header at lba and reseals it.
func (d *memDisk) edit(lba uint64, f func(h []byte)) {
	f(d.sector(lba))
	reseal(d.sector(lba))
}

// editArray changes the array of the header at lba, then fixes both CRCs.
func (d *memDisk) editArray(lba uint64, f func(array []byte)) {
	h := d.sector(lba)
	at := binary.LittleEndian.Uint64(h[72:])
	size := uint64(binary.LittleEndian.Uint32(h[80:])) * uint64(binary.LittleEndian.Uint32(h[84:]))
	array := d.b[at*uint64(d.ss):][:size]
	f(array)
	d.edit(lba, func(h []byte) { binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(array)) })
}

// valid reports whether the header at lba and its array check out.
func (d *memDisk) valid(t testing.TB, lba uint64) bool {
	t.Helper()
	c, err := (device{r: d.clone(), ss: d.ss, sectors: d.end() + 1}).copyAt(lba)
	if err != nil {
		t.Fatal(err)
	}
	return c.valid()
}

// survivor reports whether FreeBSD (g_part_gpt.c), the strictest reader, finds
// a valid copy: the primary; failing that the backup where a self-consistent
// primary header names it, and in the last sector only when that header is
// itself bad.
func (d *memDisk) survivor(t testing.TB) bool {
	t.Helper()
	if d.valid(t, 1) {
		return true
	}
	c, err := (device{r: d.clone(), ss: d.ss, sectors: d.end() + 1}).copyAt(1)
	if err != nil {
		t.Fatal(err)
	}
	if c != nil {
		return d.valid(t, c.hdr.alt)
	}
	return d.valid(t, d.end())
}

func grow(t testing.TB, d *memDisk, index int, sectors uint64) Growth {
	t.Helper()
	g, err := PlanGrow(d, int64(len(d.b)), d.ss, index, sectors)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(d); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestGrowGPT(t *testing.T) {
	for _, ss := range []int{512, 4096} {
		// Slot order differs from disk order, and slot 1 is free.
		d := newGPTDisk(ss, 100, part{2, 20, 29}, part{0, 30, 49})
		d.enlarge(100)
		before := bytes.Clone(d.b)
		g := grow(t, d, 0, GrowToEnd)

		n := uint64((testEntries*128 + ss - 1) / ss)
		lastUsable := 199 - n - 1
		want := Growth{Index: 0, SectorSize: ss, StartLBA: 30, OldSectors: 20,
			NewSectors: lastUsable - 30 + 1, OldBackupLBA: 99, NewBackupLBA: 199}
		if g.Index != want.Index || g.SectorSize != ss || g.StartLBA != 30 || g.OldSectors != 20 ||
			g.NewSectors != want.NewSectors || g.OldBackupLBA != 99 || g.NewBackupLBA != 199 {
			t.Fatalf("plan %+v, want %+v", g, want)
		}
		if !d.valid(t, 1) || !d.valid(t, 199) || d.syncs != 6 {
			t.Fatalf("invalid table, %d syncs", d.syncs)
		}
		le := binary.LittleEndian
		for _, at := range []uint64{1, 199} {
			h := d.sector(at)
			if le.Uint64(h[24:]) != at || le.Uint64(h[32:]) != 200-at || le.Uint64(h[48:]) != lastUsable ||
				!bytes.Equal(h[56:72], []byte("disk-guid-123456")) {
				t.Fatalf("header at %d: %x", at, h[:92])
			}
		}
		// Only the ending LBA of entry 0 differs in either array.
		old := before[2*ss:][:testEntries*128]
		for _, at := range []uint64{2, 199 - n} {
			got := bytes.Clone(d.b[at*uint64(ss):][:testEntries*128])
			if le.Uint64(got[40:]) != lastUsable {
				t.Fatalf("ending LBA %d", le.Uint64(got[40:]))
			}
			copy(got[40:48], old[40:48])
			if !bytes.Equal(got, old) {
				t.Fatal("another byte of the array changed")
			}
		}
		// The MBR: only the protective size.
		mbr := bytes.Clone(d.sector(0))
		if le.Uint32(mbr[446+12:]) != 199 {
			t.Fatalf("protective size %d", le.Uint32(mbr[446+12:]))
		}
		copy(mbr[446+12:446+16], before[446+12:])
		if !bytes.Equal(mbr, before[:ss]) {
			t.Fatal("MBR changed")
		}
		// Data and the old backup sectors are not touched.
		if !bytes.Equal(d.b[(2+n)*uint64(ss):(199-n)*uint64(ss)], before[(2+n)*uint64(ss):(199-n)*uint64(ss)]) {
			t.Fatal("data changed")
		}
		if again := grow(t, d, 0, GrowToEnd); again.Changed() {
			t.Fatal("second plan writes")
		}
		p, err := List(byteReaderAt(d.b), int64(len(d.b)))
		if ss == 512 && (err != nil || len(p) != 2) {
			t.Fatal(p, err)
		}
	}
}

func TestGrowGPTRelocateOnly(t *testing.T) {
	d := newGPTDisk(512, 100, part{0, 30, 49})
	d.enlarge(50)
	g := grow(t, d, 0, 20)
	if g.NewSectors != 20 || !d.valid(t, 149) || d.writes != 4 {
		// The primary array does not change, so it is not rewritten.
		t.Fatalf("%+v, %d writes", g, d.writes)
	}
}

func TestProtectiveEntryRules(t *testing.T) {
	size := func(d *memDisk, slot int) uint32 {
		return binary.LittleEndian.Uint32(d.sector(0)[446+16*slot+12:])
	}
	// NetBSD arm64: FAT in entry 0, and 0xEE in entry 3 covering only the
	// start of the disk.
	d := newGPTDisk(512, 200, part{0, 40, 59}, part{1, 60, 99})
	setMBR(d.sector(0), 0, 0x0C, 40, 20)
	setMBR(d.sector(0), 3, 0xEE, 1, 39)
	d.enlarge(100)
	before := bytes.Clone(d.sector(0))
	grow(t, d, 1, GrowToEnd)
	if !bytes.Equal(d.sector(0), before) {
		t.Fatalf("hybrid MBR changed: %x", d.sector(0)[446:])
	}
	// A 0xEE entry that does not start at sector 1 is left alone.
	d = newGPTDisk(512, 100, part{0, 40, 59})
	setMBR(d.sector(0), 0, 0xEE, 2, 7)
	d.enlarge(10)
	grow(t, d, 0, GrowToEnd)
	if size(d, 0) != 7 {
		t.Fatal(size(d, 0))
	}
	// Beyond 32 bits the size saturates.
	mbr := make([]byte, 512)
	setMBR(mbr, 2, 0xEE, 1, 5)
	growProtective(mbr, 2, 1<<40)
	if got := binary.LittleEndian.Uint32(mbr[446+2*16+12:]); got != math.MaxUint32 {
		t.Fatal(got)
	}
}

// Every write fails in turn, after each possible number of whole sectors.
// One valid copy must remain, and planning again must finish the work.
func TestGrowGPTInterrupted(t *testing.T) {
	cases := []struct {
		name    string
		disk    int // sectors added
		index   int
		sectors uint64
	}{
		{"large", 100, 0, GrowToEnd},
		{"smaller than the backup", 3, 0, GrowToEnd},
		{"exactly the backup", 9, 0, GrowToEnd},
		{"one sector", 1, 0, GrowToEnd},
		{"partition only", 0, 0, 30},
		{"relocation only", 100, 0, 20},
		{"small relocation only", 2, 0, 20},
	}
	for _, ss := range []int{512, 4096} {
		for _, c := range cases {
			// Partition 0 leaves ten free sectors before the backup.
			n := uint64((testEntries*128 + ss - 1) / ss)
			first := 100 - n - 1 - 10 - 20
			start := newGPTDisk(ss, 100, part{0, first, first + 19}, part{1, first - 5, first - 1})
			start.enlarge(c.disk)
			done := start.clone()
			g := grow(t, done, c.index, c.sectors)
			for failAt := 1; failAt <= done.writes; failAt++ {
				length := len(g.writes[failAt-1].data) / ss
				for torn := range length {
					d := start.clone()
					d.failAt, d.torn = failAt, torn
					plan, err := PlanGrow(d, int64(len(d.b)), ss, c.index, c.sectors)
					if err != nil {
						t.Fatal(err)
					}
					if err := plan.Apply(d); !errors.Is(err, io.ErrClosedPipe) || !errors.Is(err, ErrGPT) {
						t.Fatal(err)
					}
					if !d.survivor(t) {
						t.Fatalf("%s ss=%d write %d torn %d: no valid copy", c.name, ss, failAt, torn)
					}
					again, err := PlanGrow(d, int64(len(d.b)), ss, c.index, c.sectors)
					if err != nil {
						t.Fatalf("%s ss=%d write %d torn %d: %v", c.name, ss, failAt, torn, err)
					}
					if err := again.Apply(d); err != nil {
						t.Fatal(err)
					}
					if !d.valid(t, 1) || !d.valid(t, d.end()) ||
						!bytes.Equal(d.sector(1), done.sector(1)) ||
						!bytes.Equal(d.sector(d.end()), done.sector(done.end())) {
						t.Fatalf("%s ss=%d write %d torn %d: different end state", c.name, ss, failAt, torn)
					}
				}
			}
		}
	}
}

// halfDone returns a disk whose growth stopped while writing the primary
// array: the only good copy is the new backup.
func halfDone(t *testing.T) *memDisk {
	d := newGPTDisk(512, 100, part{0, 40, 59})
	d.enlarge(100)
	g, err := PlanGrow(d, int64(len(d.b)), 512, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	d.failAt, d.torn = 4, 1 // the primary entry array
	if err := g.Apply(d); err == nil {
		t.Fatal("no failure")
	}
	d.sector(2)[200] ^= 1
	d.failAt, d.reads = 0, 0
	return d
}

func TestGrowGPTRefusals(t *testing.T) {
	le := binary.LittleEndian
	put32 := func(off int, v uint32) func([]byte) {
		return func(h []byte) { le.PutUint32(h[off:], v) }
	}
	put64 := func(off int, v uint64) func([]byte) {
		return func(h []byte) { le.PutUint64(h[off:], v) }
	}
	primary := func(f func([]byte)) func(*memDisk) {
		return func(d *memDisk) { d.edit(1, f) }
	}
	both := func(f func(array []byte)) func(*memDisk) {
		return func(d *memDisk) { d.editArray(1, f); d.editArray(99, f) }
	}
	// The disk is 100 sectors: usable 10..90, one partition 40..59.
	cases := []struct {
		name    string
		change  func(d *memDisk)
		index   int
		sectors uint64
		want    error
	}{
		{"no MBR", func(d *memDisk) { d.sector(0)[510] = 0 }, 0, GrowToEnd, ErrNoTable},
		{"no 0xEE", func(d *memDisk) { setMBR(d.sector(0), 0, 0x83, 1, 99) }, 0, GrowToEnd, ErrMalformed},
		{"two 0xEE", func(d *memDisk) { setMBR(d.sector(0), 1, 0xEE, 1, 99) }, 0, GrowToEnd, ErrMalformed},
		{"signature", primary(put32(0, 0)), 0, GrowToEnd, ErrCorrupt},
		{"revision", primary(put32(8, 1)), 0, GrowToEnd, ErrCorrupt},
		{"header size small", func(d *memDisk) { d.sector(1)[12] = 91 }, 0, GrowToEnd, ErrCorrupt},
		{"header size large", func(d *memDisk) { le.PutUint32(d.sector(1)[12:], 513) }, 0, GrowToEnd, ErrCorrupt},
		{"header CRC", func(d *memDisk) { d.sector(1)[40] ^= 1 }, 0, GrowToEnd, ErrCorrupt},
		{"MyLBA", primary(put64(24, 2)), 0, GrowToEnd, ErrCorrupt},
		{"first usable low", primary(put64(40, 1)), 0, GrowToEnd, ErrCorrupt},
		{"first after last", primary(put64(40, 91)), 0, GrowToEnd, ErrCorrupt},
		{"last beyond device", primary(put64(48, 100)), 0, GrowToEnd, ErrCorrupt},
		{"no entries", primary(put32(80, 0)), 0, GrowToEnd, ErrCorrupt},
		{"too many entries", primary(put32(80, MaxPartitionEntries+1)), 0, GrowToEnd, ErrCorrupt},
		{"entry small", primary(put32(84, 120)), 0, GrowToEnd, ErrCorrupt},
		{"entry large", primary(put32(84, MaxEntrySize+8)), 0, GrowToEnd, ErrCorrupt},
		{"entry unaligned", primary(put32(84, 132)), 0, GrowToEnd, ErrCorrupt},
		{"array at 1", primary(put64(72, 1)), 0, GrowToEnd, ErrCorrupt},
		{"array beyond", primary(put64(72, 100)), 0, GrowToEnd, ErrCorrupt},
		{"array overruns", primary(put64(72, 93)), 0, GrowToEnd, ErrCorrupt},
		{"array in usable", primary(put64(72, 20)), 0, GrowToEnd, ErrCorrupt},
		{"array after usable", primary(put64(72, 91)), 0, GrowToEnd, ErrCorrupt},
		{"array CRC", func(d *memDisk) { d.sector(2)[200] ^= 1 }, 0, GrowToEnd, ErrCorrupt},
		{"array CRC, grown", func(d *memDisk) { d.sector(2)[200] ^= 1; d.enlarge(10) }, 0, GrowToEnd, ErrCorrupt},
		{"shrunk disk", func(d *memDisk) { d.b = d.b[:len(d.b)-512] }, 0, GrowToEnd, ErrShrunk},
		{"backup in usable", primary(put64(32, 90)), 0, GrowToEnd, ErrCorrupt},
		{"backup too close", primary(put64(32, 98)), 0, GrowToEnd, ErrCorrupt},
		{"backup header CRC", func(d *memDisk) { d.sector(99)[40] ^= 1 }, 0, GrowToEnd, ErrCorrupt},
		{"backup header CRC, grown", func(d *memDisk) { d.sector(99)[40] ^= 1; d.enlarge(50) }, 0, GrowToEnd, ErrCorrupt},
		{"backup array CRC, grown", func(d *memDisk) { d.sector(91)[200] ^= 1; d.enlarge(50) }, 0, GrowToEnd, ErrCorrupt},
		{"backup disk GUID", func(d *memDisk) { d.edit(99, func(h []byte) { h[56] ^= 1 }) }, 0, GrowToEnd, ErrCorrupt},
		{"backup alternate", func(d *memDisk) { d.edit(99, put64(32, 2)) }, 0, GrowToEnd, ErrCorrupt},
		{"backup last usable", func(d *memDisk) { d.edit(99, put64(48, 89)) }, 0, GrowToEnd, ErrCorrupt},
		{"backup moved partition", func(d *memDisk) { d.editArray(99, func(a []byte) { a[32] = 41 }) }, 0, GrowToEnd, ErrCorrupt},
		{"backup shorter partition", func(d *memDisk) { d.editArray(99, func(a []byte) { a[40] = 50 }) }, 0, GrowToEnd, ErrCorrupt},
		{"backup renamed", func(d *memDisk) { d.editArray(99, func(a []byte) { a[56] = 'x' }) }, 0, GrowToEnd, ErrCorrupt},
		{"backup two grown", func(d *memDisk) {
			d.editArray(1, func(a []byte) { copy(a[128:256], a[:128]); a[128+32], a[128+40] = 20, 29 })
			d.editArray(99, func(a []byte) { copy(a[128:256], a[:128]); a[128+32], a[128+40] = 20, 30; a[40] = 60 })
		}, 0, GrowToEnd, ErrCorrupt},
		{"index negative", func(*memDisk) {}, -1, GrowToEnd, ErrNotFound},
		{"index high", func(*memDisk) {}, testEntries, GrowToEnd, ErrNotFound},
		// An index outside the table is refused before the entries are judged.
		{"index negative, overlap", both(func(a []byte) { copy(a[128:256], a[:128]); a[128+32], a[128+40] = 59, 70 }), -1, GrowToEnd, ErrNotFound},
		{"index high, overlap", both(func(a []byte) { copy(a[128:256], a[:128]); a[128+32], a[128+40] = 59, 70 }), testEntries, GrowToEnd, ErrNotFound},
		{"unused", func(*memDisk) {}, 1, GrowToEnd, ErrNotFound},
		{"entry before usable", both(func(a []byte) { a[32] = 9 }), 0, GrowToEnd, ErrMalformed},
		{"entry inverted", both(func(a []byte) { a[40] = 39 }), 0, GrowToEnd, ErrMalformed},
		{"entry after usable", both(func(a []byte) { a[40] = 91 }), 0, GrowToEnd, ErrMalformed},
		{"overlap", both(func(a []byte) { copy(a[128:256], a[:128]); a[128+32], a[128+40] = 59, 70 }), 0, GrowToEnd, ErrOverlap},
		{"not last", both(func(a []byte) { copy(a[128:256], a[:128]); a[128+32], a[128+40] = 70, 79 }), 0, GrowToEnd, ErrNotLast},
		{"shrink", func(*memDisk) {}, 0, 19, ErrShrink},
		{"beyond", func(*memDisk) {}, 0, 52, ErrBeyondDevice},
		{"overflow", func(*memDisk) {}, 0, math.MaxUint64 - 1, ErrBeyondDevice},
	}
	for _, c := range cases {
		d := newGPTDisk(512, 100, part{0, 40, 59})
		c.change(d)
		before := bytes.Clone(d.b)
		g, err := PlanGrow(d, int64(len(d.b)), 512, c.index, c.sectors)
		if !errors.Is(err, c.want) || !errors.Is(err, ErrGPT) || g.Changed() {
			t.Errorf("%s: %v", c.name, err)
		}
		if !bytes.Equal(before, d.b) {
			t.Errorf("%s: wrote", c.name)
		}
	}

	d := newGPTDisk(512, 100, part{0, 40, 59})
	for name, c := range map[string]struct {
		size int64
		ss   int
		want error
	}{
		"sector size": {int64(len(d.b)), 1024, ErrMalformed},
		"tiny":        {5 * 512, 512, ErrNoTable},
		"negative":    {-1, 512, ErrNoTable},
	} {
		if _, err := PlanGrow(d.clone(), c.size, c.ss, 0, GrowToEnd); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A backup whose usable range reaches past where the new one can end is not
// trusted.
func TestGrowGPTLastUsableNeverMovesBack(t *testing.T) {
	d := newGPTDisk(512, 100, part{0, 40, 59})
	d.sector(2)[200] ^= 1 // the primary array no longer matches its header
	d.edit(99, func(h []byte) {
		binary.LittleEndian.PutUint64(h[48:], 98)
		binary.LittleEndian.PutUint64(h[72:], 2)
		binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(d.b[2*512:][:testEntries*128]))
	})
	// The disk is what is refused, whatever size was asked for.
	for _, sectors := range []uint64{GrowToEnd, 1} {
		_, err := PlanGrow(d, int64(len(d.b)), 512, 0, sectors)
		if !errors.Is(err, ErrCorrupt) {
			t.Fatal(sectors, err)
		}
	}
}

func TestGrowGPTResume(t *testing.T) {
	d := halfDone(t)
	// Another size would rewrite the only good copy.
	for _, sectors := range []uint64{60, 20} {
		g, err := PlanGrow(d, int64(len(d.b)), 512, 0, sectors)
		if err == nil || g.Changed() {
			t.Fatalf("%d sectors: %v", sectors, err)
		}
	}
	grow(t, d, 0, 50)
	if !d.valid(t, 1) || !d.valid(t, d.end()) {
		t.Fatal("not repaired")
	}
}

func TestGrowGPTReadErrors(t *testing.T) {
	for name, start := range map[string]*memDisk{
		"grown": func() *memDisk {
			d := newGPTDisk(512, 100, part{0, 40, 59})
			d.enlarge(100)
			return d
		}(),
		"half done": halfDone(t),
	} {
		count := start.clone()
		if _, err := PlanGrow(count, int64(len(count.b)), 512, 0, 50); err != nil {
			t.Fatal(name, err)
		}
		for i := 1; i <= count.reads; i++ {
			d := start.clone()
			d.failRead = i
			g, err := PlanGrow(d, int64(len(d.b)), 512, 0, 50)
			if !errors.Is(err, io.ErrClosedPipe) || !errors.Is(err, ErrGPT) || g.Changed() {
				t.Fatalf("%s read %d: %v", name, i, err)
			}
		}
	}
}

func TestGrowGPTApply(t *testing.T) {
	d := newGPTDisk(512, 100, part{0, 40, 59})
	if err := (Growth{}).Apply(d); !errors.Is(err, ErrPlan) || d.writes != 0 {
		t.Fatal(err)
	}
	d.enlarge(10)
	g, err := PlanGrow(d, int64(len(d.b)), 512, 0, GrowToEnd)
	if err != nil {
		t.Fatal(err)
	}
	d.syncErr = io.ErrShortWrite
	if err := g.Apply(d); !errors.Is(err, io.ErrShortWrite) || !errors.Is(err, ErrGPT) || d.writes != 1 {
		t.Fatal(err, d.writes)
	}
}

// FuzzPlanGrow asserts that an accepted plan writes only the MBR size, the two
// headers and the two arrays, never shrinks, and leaves a table it agrees with.
// fix reseals the headers, so that the fuzzer gets past the checksums.
func FuzzPlanGrow(f *testing.F) {
	d := newGPTDisk(512, 48, part{0, 12, 19})
	f.Add(d.b, 0, false, 0, uint64(GrowToEnd), false)
	f.Add(d.b, 16, false, 0, uint64(10), true)
	f.Fuzz(func(t *testing.T, img []byte, added int, big bool, index int, sectors uint64, fix bool) {
		ss := 512
		if big {
			ss = 4096
		}
		if len(img) > 1<<20 || added < 0 || added > 64 {
			return
		}
		d := &memDisk{b: bytes.Clone(img[:len(img)/ss*ss]), ss: ss}
		d.enlarge(added)
		if fix && len(d.b) >= 6*ss {
			for _, lba := range []uint64{1, uint64(len(img)/ss) - 1, d.end()} {
				if lba <= d.end() {
					reseal(d.sector(lba))
				}
			}
		}
		before := bytes.Clone(d.b)
		g, err := PlanGrow(d, int64(len(d.b)), ss, index, sectors)
		if err != nil {
			if !errors.Is(err, ErrGPT) {
				t.Fatalf("untyped error %v", err)
			}
			return
		}
		if g.NewSectors < g.OldSectors || g.StartLBA+g.NewSectors > d.end() || g.NewBackupLBA != d.end() {
			t.Fatalf("plan %+v", g)
		}
		if err := g.Apply(d); err != nil {
			t.Fatal(err)
		}
		for _, w := range g.writes {
			copy(before[w.off:], w.data)
		}
		if !bytes.Equal(before, d.b) || !d.valid(t, 1) || !d.valid(t, d.end()) {
			t.Fatal("table not valid after Apply")
		}
		// Nothing lands in the usable range.
		h := d.sector(1)
		first, last := binary.LittleEndian.Uint64(h[40:]), binary.LittleEndian.Uint64(h[48:])
		for _, w := range g.writes {
			from, to := uint64(w.off)/uint64(ss), uint64(w.off+int64(len(w.data)))/uint64(ss)-1
			if from <= last && to >= first {
				t.Fatalf("%s written over data [%d,%d]", w.what, from, to)
			}
		}
		again, err := PlanGrow(d, int64(len(d.b)), ss, index, g.NewSectors)
		if err != nil || again.Changed() {
			t.Fatalf("second plan: %v, %+v", err, again)
		}
	})
}
