package gpt

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// Refusals of [PlanGrowMBR]. Each wraps [ErrGPT]. A structurally unusable
// table is reported with [ErrNoTable] or [ErrMalformed], an empty or
// non-existent slot with [ErrNotFound].
var (
	// ErrGPTDisk means the disk carries a GPT header or a protective (0xEE)
	// MBR entry: its MBR is not the authoritative table.
	ErrGPTDisk = fmt.Errorf("%w: GPT or protective MBR", ErrGPT)
	// ErrExtended means the entry to grow is an extended partition.
	ErrExtended = fmt.Errorf("%w: extended partition", ErrGPT)
	// ErrShrink means the requested size is smaller than the current one.
	ErrShrink = fmt.Errorf("%w: a partition is never shrunk", ErrGPT)
	// ErrBeyondDevice means the grown partition would end after the device.
	ErrBeyondDevice = fmt.Errorf("%w: partition would end beyond the device", ErrGPT)
	// ErrTooLarge means the grown partition would not fit 32-bit sectors.
	ErrTooLarge = fmt.Errorf("%w: partition would not fit 32-bit sector numbers", ErrGPT)
	// ErrOverlap means the grown partition would overlap another entry.
	ErrOverlap = fmt.Errorf("%w: partitions would overlap", ErrGPT)
	// ErrUnplanned means an [MBRGrowth] that [PlanGrowMBR] did not return.
	ErrUnplanned = fmt.Errorf("%w: growth was not planned", ErrGPT)
)

const (
	mbrTableOffset = 446
	mbrEntrySize   = 16

	typeExtendedCHS   = 0x05
	typeExtendedLBA   = 0x0F
	typeExtendedLinux = 0x85
	typeProtective    = 0xEE
)

// Geometry is the cylinder/head/sector geometry used to encode the CHS address
// of a partition's last sector. It is not recorded in the MBR, so the caller
// supplies the one its partitioning tool uses (on OpenBSD, the disklabel's
// tracks per cylinder and sectors per track). The zero value encodes the
// saturated address that tells readers to use the LBA fields.
type Geometry struct {
	Heads, Sectors uint32
}

// MBRGrowth is a validated enlargement of one MBR entry, made by
// [PlanGrowMBR] and applied by [MBRGrowth.Apply].
type MBRGrowth struct {
	// Index is the 0-based MBR slot.
	Index int
	// Type is the MBR partition type byte of the slot.
	Type byte
	// StartLBA is the first sector of the partition. It never changes.
	StartLBA uint32
	// OldSectors and NewSectors are the sizes before and after.
	OldSectors, NewSectors uint32

	sector [SectorSize]byte // sector 0 as it must be written
}

// Changed reports whether [MBRGrowth.Apply] has anything to write.
func (g MBRGrowth) Changed() bool { return g.NewSectors != g.OldSectors }

// Apply writes sector 0 with the enlarged entry, as one aligned write of
// [SectorSize] bytes. Only the entry's size and ending CHS address differ from
// the sector [PlanGrowMBR] read. It writes nothing when the plan changes
// nothing. A value that [PlanGrowMBR] did not return (the zero MBRGrowth, one
// built by hand, one decoded from a serialised form) carries no sector and is
// refused with [ErrUnplanned]. The caller is responsible for the disk not
// having changed since the plan was made, and for syncing w.
func (g MBRGrowth) Apply(w io.WriterAt) error {
	if g.sector[510] != 0x55 || g.sector[511] != 0xAA {
		return ErrUnplanned
	}
	if !g.Changed() {
		return nil
	}
	if _, err := w.WriteAt(g.sector[:], 0); err != nil {
		return fmt.Errorf("%w: write MBR: %w", ErrGPT, err)
	}
	return nil
}

// PlanGrowMBR validates the enlargement of MBR slot index (0..3) to newSectors
// sectors of [SectorSize] bytes on a device of deviceSize bytes, without
// writing anything. The start of the partition is never moved. Asking for the
// current size is valid and yields a plan that changes nothing.
//
// Reads are whole, aligned sectors, so r may be a raw disk device.
//
// Sectors are assumed to be [SectorSize] (512) bytes, which cannot be detected
// here: the caller checks the device's logical sector size first, or the bound
// taken from deviceSize is wrong on a disk with larger sectors.
//
// An MBR holds 32-bit sector numbers, so nothing can end past 2 TiB. A larger
// newSectors is refused with [ErrTooLarge], never reduced: a caller growing to
// the end of a larger disk caps it at math.MaxUint32 minus the start.
func PlanGrowMBR(r io.ReaderAt, deviceSize int64, index int, newSectors uint64, geo Geometry) (MBRGrowth, error) {
	var plan MBRGrowth
	if index < 0 || index > 3 {
		return MBRGrowth{}, fmt.Errorf("%w: MBR index %d", ErrNotFound, index)
	}
	if deviceSize < 2*SectorSize {
		return MBRGrowth{}, fmt.Errorf("%w: device of %d bytes", ErrNoTable, deviceSize)
	}
	if r == nil {
		return MBRGrowth{}, fmt.Errorf("%w: no reader", ErrMalformed)
	}
	s := plan.sector[:]
	if _, err := r.ReadAt(s, 0); err != nil {
		return MBRGrowth{}, fmt.Errorf("%w: read MBR: %w", ErrMalformed, err)
	}
	if s[510] != 0x55 || s[511] != 0xAA {
		return MBRGrowth{}, fmt.Errorf("%w: no MBR signature", ErrNoTable)
	}
	var header [SectorSize]byte
	if _, err := r.ReadAt(header[:], SectorSize); err != nil {
		return MBRGrowth{}, fmt.Errorf("%w: read sector 1: %w", ErrMalformed, err)
	}
	if string(header[:8]) == "EFI PART" {
		return MBRGrowth{}, fmt.Errorf("%w: GPT header present", ErrGPTDisk)
	}
	entry := func(i int) []byte {
		return s[mbrTableOffset+i*mbrEntrySize : mbrTableOffset+(i+1)*mbrEntrySize]
	}
	for i := 0; i < 4; i++ {
		e := entry(i)
		if e[4] == typeProtective {
			return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d has type 0xEE", ErrGPTDisk, i)
		}
		if e[0] != 0x00 && e[0] != 0x80 {
			return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d has status %#02x", ErrMalformed, i, e[0])
		}
	}

	e := entry(index)
	typ := e[4]
	start := binary.LittleEndian.Uint32(e[8:12])
	old := binary.LittleEndian.Uint32(e[12:16])
	switch {
	case typ == 0:
		return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d is unused", ErrNotFound, index)
	case typ == typeExtendedCHS || typ == typeExtendedLBA || typ == typeExtendedLinux:
		return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d has type %#02x", ErrExtended, index, typ)
	case start == 0 || old == 0:
		return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d has start %d and size %d",
			ErrMalformed, index, start, old)
	}
	devSectors := uint64(deviceSize) / SectorSize
	if uint64(start)+uint64(old) > devSectors {
		return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d already ends beyond the device", ErrMalformed, index)
	}
	if newSectors < uint64(old) {
		return MBRGrowth{}, fmt.Errorf("%w: %d sectors to %d", ErrShrink, old, newSectors)
	}
	// Compared before adding, so that a huge newSectors cannot wrap around.
	if newSectors > math.MaxUint32-uint64(start) {
		return MBRGrowth{}, fmt.Errorf("%w: start %d, size %d", ErrTooLarge, start, newSectors)
	}
	end := uint64(start) + newSectors // exclusive
	if end > devSectors {
		return MBRGrowth{}, fmt.Errorf("%w: end sector %d, device has %d", ErrBeyondDevice, end, devSectors)
	}
	for i := 0; i < 4; i++ {
		o := entry(i)
		oStart := uint64(binary.LittleEndian.Uint32(o[8:12]))
		oSize := uint64(binary.LittleEndian.Uint32(o[12:16]))
		if i == index || (o[4] == 0 && oSize == 0) {
			continue
		}
		// A used entry of unknown (zero) size still occupies its start.
		if oStart < end && uint64(start) < oStart+max(oSize, 1) {
			return MBRGrowth{}, fmt.Errorf("%w: MBR slot %d [%d,%d) and slot %d [%d,%d)",
				ErrOverlap, index, start, end, i, oStart, oStart+oSize)
		}
	}

	plan.Index, plan.Type, plan.StartLBA = index, typ, start
	plan.OldSectors, plan.NewSectors = old, uint32(newSectors)
	if plan.Changed() {
		binary.LittleEndian.PutUint32(e[12:16], plan.NewSectors)
		putCHS(e[5:8], end-1, geo)
	}
	return plan, nil
}

// putCHS encodes lba into the three bytes head, sector and cylinder of an MBR
// entry, as OpenBSD's fdisk does: an address that does not fit, or an unusable
// geometry, becomes 1023/254/63.
func putCHS(dst []byte, lba uint64, geo Geometry) {
	cyl, head, sect := uint64(1023), uint64(254), uint64(63)
	if geo.Heads != 0 && geo.Sectors != 0 {
		h, s := uint64(geo.Heads), uint64(geo.Sectors)
		c, hd, sc := lba/s/h, (lba/s)%h, lba%s+1
		if c <= cyl && hd <= head && sc <= sect {
			cyl, head, sect = c, hd, sc
		}
	}
	dst[0] = byte(head)
	dst[1] = byte(sect&0x3F) | byte((cyl&0x300)>>2)
	dst[2] = byte(cyl)
}
