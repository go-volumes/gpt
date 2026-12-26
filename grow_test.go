package gpt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"testing"
)

// disk is a two-sector image with an MBR, able to take writes.
type disk struct {
	b      []byte
	writes []int64
	failAt int64 // ReadAt fails at this offset when fail is set
	fail   bool
}

func (d *disk) ReadAt(p []byte, off int64) (int, error) {
	if len(p)%SectorSize != 0 || off%SectorSize != 0 {
		return 0, errors.New("unaligned read")
	}
	if d.fail && off == d.failAt {
		return 0, io.ErrClosedPipe
	}
	return copy(p, d.b[off:]), nil
}

func (d *disk) WriteAt(p []byte, off int64) (int, error) {
	if d.fail {
		return 0, io.ErrClosedPipe
	}
	d.writes = append(d.writes, off, int64(len(p)))
	return copy(d.b[off:], p), nil
}

type slot struct {
	status, typ byte
	start, size uint32
}

func newDisk(slots ...slot) *disk {
	d := &disk{b: make([]byte, 2*SectorSize)}
	for i := range d.b[:446] {
		d.b[i] = byte(i) // boot code that must survive
	}
	copy(d.b[440:446], "sig\x00\x00\x00")
	d.b[510], d.b[511] = 0x55, 0xAA
	for i, s := range slots {
		e := d.b[446+16*i:]
		e[0], e[4] = s.status, s.typ
		e[1], e[2], e[3], e[5], e[6], e[7] = 1, 2, 3, 4, 5, 6
		binary.LittleEndian.PutUint32(e[8:], s.start)
		binary.LittleEndian.PutUint32(e[12:], s.size)
	}
	return d
}

var openbsd = slot{0x80, 0xA6, 64, 1000}

func TestGrowMBR(t *testing.T) {
	d := newDisk(slot{typ: 0xEF, start: 1, size: 63}, openbsd)
	before := bytes.Clone(d.b)
	plan, err := PlanGrowMBR(d, 5000*SectorSize+100, 1, 4936, Geometry{Heads: 255, Sectors: 63})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Changed() || plan.Index != 1 || plan.Type != 0xA6 || plan.StartLBA != 64 ||
		plan.OldSectors != 1000 || plan.NewSectors != 4936 {
		t.Fatalf("plan %+v", plan)
	}
	if !bytes.Equal(d.b, before) {
		t.Fatal("planning wrote")
	}
	if err := plan.Apply(d); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(before)
	e := want[446+16:]
	binary.LittleEndian.PutUint32(e[12:], 4936)
	// Last sector 4999 is cylinder 0, head 79, sector 23.
	e[5], e[6], e[7] = 79, 23, 0
	if !bytes.Equal(d.b, want) {
		t.Fatalf("sector 0 differs:\n got %x\nwant %x", d.b[446:512], want[446:512])
	}
	if len(d.writes) != 2 || d.writes[0] != 0 || d.writes[1] != SectorSize {
		t.Fatalf("writes %v", d.writes)
	}
	parts, err := List(bytes.NewReader(append(d.b, make([]byte, 4998*SectorSize)...)), 5000*SectorSize)
	if err != nil || len(parts) != 2 || parts[1].Length != 4936*SectorSize || parts[1].StartOffset != 64*SectorSize {
		t.Fatalf("List: %v %+v", err, parts)
	}
}

func TestGrowMBRNoChange(t *testing.T) {
	d := newDisk(openbsd)
	plan, err := PlanGrowMBR(d, 2000*SectorSize, 0, 1000, Geometry{})
	if err != nil || plan.Changed() {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	if err := plan.Apply(d); err != nil || d.writes != nil {
		t.Fatalf("Apply: %v, writes %v", err, d.writes)
	}
}

// Writing the sector of a plan that has none would zero the MBR.
func TestGrowMBRApplyUnplanned(t *testing.T) {
	d := newDisk(openbsd)
	before := bytes.Clone(d.b)
	half := MBRGrowth{OldSectors: 10, NewSectors: 20}
	half.sector[510] = 0x55
	for _, p := range []MBRGrowth{{}, {OldSectors: 10, NewSectors: 20}, half} {
		if err := p.Apply(d); !errors.Is(err, ErrUnplanned) || !errors.Is(err, ErrGPT) {
			t.Fatalf("Apply: %v", err)
		}
	}
	if d.writes != nil || !bytes.Equal(d.b, before) {
		t.Fatalf("writes %v", d.writes)
	}
}

func TestGrowMBRNilReader(t *testing.T) {
	if _, err := PlanGrowMBR(nil, 2000*SectorSize, 0, 1000, Geometry{}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

// Every run after the first growth: the partition already ends where the
// device does, which is not an error.
func TestGrowMBRAlreadyAtDeviceEnd(t *testing.T) {
	plan, err := PlanGrowMBR(newDisk(openbsd), 1064*SectorSize, 0, 1000, Geometry{})
	if err != nil || plan.Changed() {
		t.Fatalf("plan %+v, %v", plan, err)
	}
}

func TestGrowMBRApplyError(t *testing.T) {
	d := newDisk(openbsd)
	plan, err := PlanGrowMBR(d, 2000*SectorSize, 0, 1001, Geometry{})
	if err != nil {
		t.Fatal(err)
	}
	d.fail = true
	if err := plan.Apply(d); !errors.Is(err, ErrGPT) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Apply: %v", err)
	}
}

func TestGrowMBRRefusals(t *testing.T) {
	const size = 2000 * SectorSize
	gptHeader := newDisk(openbsd)
	copy(gptHeader.b[512:], "EFI PART")
	noSig := newDisk(openbsd)
	noSig.b[511] = 0
	noSig0 := newDisk(openbsd)
	noSig0.b[510] = 0
	failed := func(off int64) *disk {
		d := newDisk(openbsd)
		d.fail, d.failAt = true, off
		return d
	}
	for _, tc := range []struct {
		name  string
		d     *disk
		size  int64
		index int
		want  uint64
		err   error
	}{
		{"negative index", newDisk(openbsd), size, -1, 1500, ErrNotFound},
		{"index 4", newDisk(openbsd), size, 4, 1500, ErrNotFound},
		{"tiny device", newDisk(openbsd), 1023, 0, 1500, ErrNoTable},
		{"negative device", newDisk(openbsd), -1, 0, 1500, ErrNoTable},
		{"read sector 0", failed(0), size, 0, 1500, io.ErrClosedPipe},
		{"read sector 1", failed(SectorSize), size, 0, 1500, io.ErrClosedPipe},
		{"no signature", noSig, size, 0, 1500, ErrNoTable},
		{"half signature", noSig0, size, 0, 1500, ErrNoTable},
		{"GPT header", gptHeader, size, 0, 1500, ErrGPTDisk},
		{"protective", newDisk(openbsd, slot{typ: 0xEE, start: 1, size: 1}), size, 0, 1500, ErrGPTDisk},
		{"protective in slot 3", newDisk(openbsd, slot{}, slot{}, slot{typ: 0xEE, start: 1, size: 1}), size, 0, 1500, ErrGPTDisk},
		{"overlap zero size at the same start", newDisk(openbsd, slot{typ: 0x83, start: 64}), size, 0, 1500, ErrOverlap},
		{"bad status", newDisk(openbsd, slot{status: 0x12}), size, 0, 1500, ErrMalformed},
		{"unused slot", newDisk(openbsd), size, 1, 1500, ErrNotFound},
		{"extended 05", newDisk(slot{typ: 0x05, start: 64, size: 10}), size, 0, 1500, ErrExtended},
		{"extended 0f", newDisk(slot{typ: 0x0F, start: 64, size: 10}), size, 0, 1500, ErrExtended},
		{"extended 85", newDisk(slot{typ: 0x85, start: 64, size: 10}), size, 0, 1500, ErrExtended},
		{"start 0", newDisk(slot{typ: 0xA6, size: 10}), size, 0, 1500, ErrMalformed},
		{"size 0", newDisk(slot{typ: 0xA6, start: 64}), size, 0, 1500, ErrMalformed},
		{"already beyond", newDisk(openbsd), 1063 * SectorSize, 0, 1000, ErrMalformed},
		{"shrink", newDisk(openbsd), size, 0, 999, ErrShrink},
		{"zero", newDisk(openbsd), size, 0, 0, ErrShrink},
		{"beyond device", newDisk(openbsd), size, 0, 1937, ErrBeyondDevice},
		{"32 bits", newDisk(openbsd), math.MaxInt64, 0, math.MaxUint32 - 63, ErrTooLarge},
		{"wrap", newDisk(openbsd), math.MaxInt64, 0, math.MaxUint64, ErrTooLarge},
		{"overlap", newDisk(openbsd, slot{typ: 0x83, start: 1500, size: 10}), size, 0, 1437, ErrOverlap},
		{"overlap zero size", newDisk(openbsd, slot{typ: 0x83, start: 1500}), size, 0, 1437, ErrOverlap},
		{"overlap untyped", newDisk(openbsd, slot{start: 1500, size: 10}), size, 0, 1437, ErrOverlap},
		{"already overlapping", newDisk(openbsd, slot{typ: 0x83, start: 1, size: 100}), size, 0, 1000, ErrOverlap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := bytes.Clone(tc.d.b)
			plan, err := PlanGrowMBR(tc.d, tc.size, tc.index, tc.want, Geometry{})
			if !errors.Is(err, tc.err) || !errors.Is(err, ErrGPT) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
			if plan.Changed() || !bytes.Equal(before, tc.d.b) {
				t.Fatalf("refusal left a plan %+v", plan)
			}
		})
	}
}

// Growth up to exactly the next partition and the end of the device.
func TestGrowMBRBoundaries(t *testing.T) {
	d := newDisk(openbsd, slot{typ: 0x83, start: 1500, size: 10})
	if _, err := PlanGrowMBR(d, 2000*SectorSize, 0, 1436, Geometry{}); err != nil {
		t.Fatal(err)
	}
	d = newDisk(openbsd, slot{typ: 0x83, start: 1, size: 63})
	if _, err := PlanGrowMBR(d, 2000*SectorSize, 0, 1936, Geometry{}); err != nil {
		t.Fatal(err)
	}
	d = newDisk(openbsd)
	if _, err := PlanGrowMBR(d, math.MaxInt64, 0, math.MaxUint32-64, Geometry{}); err != nil {
		t.Fatal(err)
	}
}

func TestPutCHS(t *testing.T) {
	sat := [3]byte{254, 0xFF, 0xFF}
	std := Geometry{Heads: 255, Sectors: 63}
	for _, tc := range []struct {
		lba  uint64
		geo  Geometry
		want [3]byte
	}{
		{0, std, [3]byte{0, 1, 0}},
		{63, std, [3]byte{1, 1, 0}},
		{255 * 63 * 300, std, [3]byte{0, 1 | 0x40, 44}},
		{255*63*1024 - 1, std, [3]byte{254, 0xFF, 0xFF}},
		{255 * 63 * 1024, std, sat},
		{100, Geometry{}, sat},
		{100, Geometry{Heads: 1}, sat},
		{100, Geometry{Sectors: 1}, sat},
		{255, Geometry{Heads: 256, Sectors: 1}, sat},
		{64, Geometry{Heads: 1, Sectors: 100}, sat},
		{math.MaxUint32, std, sat},
		{math.MaxUint32, Geometry{Heads: math.MaxUint32, Sectors: math.MaxUint32}, [3]byte{1, 1, 0}},
	} {
		var got [3]byte
		putCHS(got[:], tc.lba, tc.geo)
		if got != tc.want {
			t.Errorf("putCHS(%d, %+v) = %v, want %v", tc.lba, tc.geo, got, tc.want)
		}
	}
}

// FuzzPlanGrowMBR asserts that an accepted plan changes nothing outside the
// grown entry's size and ending CHS, never shrinks, and stays on the device.
func FuzzPlanGrowMBR(f *testing.F) {
	d := newDisk(slot{typ: 0xEF, start: 1, size: 63}, openbsd)
	f.Add(d.b, int64(5000*SectorSize), 1, uint64(4936), uint32(255), uint32(63))
	f.Add(d.b, int64(math.MaxInt64), 0, uint64(math.MaxUint64), uint32(0), uint32(0))
	f.Fuzz(func(t *testing.T, img []byte, size int64, index int, want uint64, heads, sectors uint32) {
		d := &disk{b: make([]byte, 2*SectorSize)}
		copy(d.b, img)
		before := bytes.Clone(d.b)
		plan, err := PlanGrowMBR(d, size, index, want, Geometry{heads, sectors})
		if err != nil {
			if !errors.Is(err, ErrGPT) {
				t.Fatalf("untyped error %v", err)
			}
			return
		}
		if err := plan.Apply(d); err != nil {
			t.Fatal(err)
		}
		off := 446 + 16*index
		if plan.NewSectors < plan.OldSectors ||
			uint64(plan.StartLBA)+uint64(plan.NewSectors) > uint64(size)/SectorSize {
			t.Fatalf("plan %+v on %d bytes", plan, size)
		}
		for i := range d.b {
			inEntry := (i >= off+5 && i < off+8) || (i >= off+12 && i < off+16)
			if !inEntry && d.b[i] != before[i] {
				t.Fatalf("byte %d changed", i)
			}
		}
	})
}
