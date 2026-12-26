package gpt

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"slices"
)

// Refusals specific to [PlanGrow]. Each wraps [ErrGPT].
var (
	// ErrCorrupt means the primary header is bad, or the primary array or the
	// backup is bad or differs from the primary in a way that neither a larger
	// disk nor an interrupted [Growth.Apply] explains. A damaged old backup
	// that looks like a half-written new one (disk grown by less than the
	// backup area, or not at all) is not refused: it is rewritten from the
	// valid primary. The system's own recovery tool is the way out.
	ErrCorrupt = fmt.Errorf("%w: corrupt or inconsistent GPT", ErrGPT)
	// ErrNotLast means another partition lies after the one to grow.
	ErrNotLast = fmt.Errorf("%w: partition is not physically last", ErrGPT)
	// ErrShrunk means the backup GPT lies beyond the end of the device.
	ErrShrunk = fmt.Errorf("%w: device is smaller than the table says", ErrGPT)
	// ErrPlan means the [Growth] was not made by [PlanGrow].
	ErrPlan = fmt.Errorf("%w: plan was not made by PlanGrow", ErrGPT)
)

// GrowToEnd, passed as the new size to [PlanGrow], grows the partition to the
// last usable sector of the enlarged disk.
const GrowToEnd = math.MaxUint64

const (
	headerSize     = 92
	headerSig      = "EFI PART"
	headerRevision = 0x00010000
)

// gptHeader is one decoded and self-consistent header.
type gptHeader struct {
	sector      []byte // the whole logical block, as read
	size        uint32
	my, alt     uint64
	first, last uint64 // usable range, inclusive
	disk        [16]byte
	entries     uint64 // LBA of the entry array
	num, esize  uint32
	arrayCRC    uint32
}

// arraySectors is the number of logical blocks of the entry array.
func (h *gptHeader) arraySectors() uint64 {
	ss := uint64(len(h.sector))
	return (uint64(h.num)*uint64(h.esize) + ss - 1) / ss
}

// sameDisk reports whether two headers describe the same table geometry.
func (h *gptHeader) sameDisk(o *gptHeader) bool {
	return h.disk == o.disk && h.first == o.first && h.num == o.num && h.esize == o.esize
}

// gptCopy is a header together with its entry array.
type gptCopy struct {
	hdr   *gptHeader
	array []byte // arraySectors() whole blocks
	ok    bool   // the array matches the header's CRC
}

func (c *gptCopy) valid() bool { return c != nil && c.ok }

type device struct {
	r       io.ReaderAt
	ss      int
	sectors uint64
}

func (d device) read(lba, count uint64) ([]byte, error) {
	b := make([]byte, count*uint64(d.ss))
	if _, err := d.r.ReadAt(b, int64(lba)*int64(d.ss)); err != nil {
		return nil, fmt.Errorf("%w: read %d sectors at %d: %w", ErrMalformed, count, lba, err)
	}
	return b, nil
}

// copyAt reads the header at lba and its array. It returns a nil copy when
// there is no self-consistent header there (signature, CRC, position and
// bounds), and an error only when the device cannot be read.
func (d device) copyAt(lba uint64) (*gptCopy, error) {
	s, err := d.read(lba, 1)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	if string(s[:8]) != headerSig || le.Uint32(s[8:]) < headerRevision {
		return nil, nil
	}
	h := &gptHeader{
		sector: s, size: le.Uint32(s[12:]),
		my: le.Uint64(s[24:]), alt: le.Uint64(s[32:]),
		first: le.Uint64(s[40:]), last: le.Uint64(s[48:]),
		entries: le.Uint64(s[72:]), num: le.Uint32(s[80:]), esize: le.Uint32(s[84:]),
		arrayCRC: le.Uint32(s[88:]),
	}
	copy(h.disk[:], s[56:72])
	if h.size < headerSize || h.size > uint32(d.ss) || headerCRC(s, h.size) != le.Uint32(s[16:]) {
		return nil, nil
	}
	if h.my != lba || h.first < 2 || h.first > h.last || h.last >= d.sectors ||
		h.num == 0 || h.num > MaxPartitionEntries ||
		h.esize < MinEntrySize || h.esize > MaxEntrySize || h.esize%8 != 0 {
		return nil, nil
	}
	n := h.arraySectors()
	// The array lies outside the usable range and inside the device.
	if h.entries < 2 || h.entries >= d.sectors || n > d.sectors-h.entries ||
		(h.entries <= h.last && h.entries+n > h.first) {
		return nil, nil
	}
	array, err := d.read(h.entries, n)
	if err != nil {
		return nil, err
	}
	sum := crc32.ChecksumIEEE(array[:uint64(h.num)*uint64(h.esize)])
	return &gptCopy{hdr: h, array: array, ok: sum == h.arrayCRC}, nil
}

// headerCRC is the CRC32 of the first size bytes with the CRC field zeroed.
func headerCRC(s []byte, size uint32) uint32 {
	b := bytes.Clone(s[:size])
	clear(b[16:20])
	return crc32.ChecksumIEEE(b)
}

// Growth is a validated enlargement of one GPT partition and the relocation
// of the backup table to the end of the device, made by [PlanGrow] and applied
// by [Growth.Apply].
type Growth struct {
	// Index is the 0-based entry.
	Index int
	// SectorSize is the logical block size the plan was made with.
	SectorSize int
	// StartLBA is the first sector of the partition. It never changes.
	StartLBA uint64
	// OldSectors and NewSectors are the partition's sizes before and after.
	OldSectors, NewSectors uint64
	// OldBackupLBA and NewBackupLBA are where the backup header was and will be.
	OldBackupLBA, NewBackupLBA uint64

	planned bool
	writes  []gptWrite // only what differs from the disk, in order
}

type gptWrite struct {
	what string
	off  int64
	data []byte
}

// Changed reports whether [Growth.Apply] has anything to write.
func (g Growth) Changed() bool { return len(g.writes) > 0 }

// Apply writes the plan, in this order, skipping what the disk already holds:
//
//  1. the backup entry array, before the end of the device;
//  2. the backup header, in the last sector;
//  3. the primary header, in sector 1, naming the new backup but still the
//     old entry array;
//  4. the primary entry array;
//  5. the primary header again, with the new array's checksum;
//  6. the protective MBR, in sector 0.
//
// If w has a Sync() error method (as *os.File does) it is called after each
// write, so that the device cannot reorder them. Given that, and that one
// logical sector is written entirely or not at all, an interruption at any
// point leaves at least one valid header and array, where FreeBSD looks for
// it: the primary until step 4, the new backup from step 2 on. Planning again
// with the same size then completes the work.
//
// From the start of step 4 until step 5 is done, only the backup is valid.
// Not every system looks at it: Linux ignores the backup of a disk whose
// primary is bad unless booted with the "gpt" option, so a BIOS-booted Linux
// guest interrupted there may find no partitions and cannot restart to resume;
// finish from another system. EDK2 firmware repairs the primary by itself.
//
// Resume before enlarging the disk again. Otherwise the new backup is no
// longer in the last sector and [PlanGrow] may refuse with [ErrCorrupt]; the
// system's recovery tool (gpart recover, gpt recover, sgdisk) is then needed.
//
// The backup area is as large as the table's entry array. A table with fewer
// than 128 entries of 128 bytes therefore keeps less than 16 KiB.
//
// The caller is responsible for the disk not having changed since the plan was
// made. A Growth that [PlanGrow] did not make is refused with [ErrPlan].
func (g Growth) Apply(w io.WriterAt) error {
	if !g.planned {
		return ErrPlan
	}
	s, _ := w.(interface{ Sync() error })
	for _, wr := range g.writes {
		if _, err := w.WriteAt(wr.data, wr.off); err != nil {
			return fmt.Errorf("%w: write %s: %w", ErrGPT, wr.what, err)
		}
		if s != nil {
			if err := s.Sync(); err != nil {
				return fmt.Errorf("%w: sync after %s: %w", ErrGPT, wr.what, err)
			}
		}
	}
	return nil
}

// PlanGrow validates, without writing anything, the enlargement of GPT entry
// index to newSectors sectors (or [GrowToEnd]) on a device of deviceSize bytes
// whose logical sectors are sectorSize bytes, 512 or 4096. The backup table is
// moved to the end of the device. The partition must be physically last, and
// is never moved or shrunk. Asking for the current size only moves the backup.
//
// GUIDs, attributes, names, every other entry and the MBR boot code are kept.
// In the MBR only the size of the 0xEE entry starting at sector 1 changes, and
// only when the larger entry would not overlap another one, so that a hybrid
// MBR whose 0xEE entry covers just the start of the disk is left as it is.
//
// Reads are whole, aligned sectors, so r may be a raw disk device.
func PlanGrow(r io.ReaderAt, deviceSize int64, sectorSize, index int, newSectors uint64) (Growth, error) {
	var none Growth
	if sectorSize != 512 && sectorSize != 4096 {
		return none, fmt.Errorf("%w: sector size %d", ErrMalformed, sectorSize)
	}
	d := device{r: r, ss: sectorSize, sectors: uint64(max(deviceSize, 0)) / uint64(sectorSize)}
	if d.sectors < 6 {
		return none, fmt.Errorf("%w: device of %d bytes", ErrNoTable, deviceSize)
	}
	end := d.sectors - 1

	mbr, err := d.read(0, 1)
	if err != nil {
		return none, err
	}
	pmbr, err := protectiveEntry(mbr)
	if err != nil {
		return none, err
	}

	p, err := d.copyAt(1)
	if err != nil {
		return none, err
	}
	if p == nil {
		return none, fmt.Errorf("%w: no valid primary header", ErrCorrupt)
	}
	ph := p.hdr
	if ph.alt > end {
		return none, fmt.Errorf("%w: backup at sector %d, last sector is %d", ErrShrunk, ph.alt, end)
	}
	n := ph.arraySectors()
	if ph.entries+n > ph.first || ph.alt <= ph.last || ph.alt-ph.last <= n {
		return none, fmt.Errorf("%w: misplaced primary array or backup", ErrCorrupt)
	}
	src, err := d.source(p, end)
	if err != nil {
		return none, err
	}

	// Everything below is decided from src, the authoritative copy.
	sh := src.hdr
	if index < 0 || index >= int(sh.num) {
		return none, fmt.Errorf("%w: index %d", ErrNotFound, index)
	}
	newAlt := end
	// end >= ph.alt > ph.last+n, so there is room for the array before it.
	newLast := newAlt - n - 1
	if newLast < sh.last {
		return none, fmt.Errorf("%w: last usable sector would move back from %d to %d", ErrCorrupt, sh.last, newLast)
	}
	start, stop, err := checkEntries(src, index)
	if err != nil {
		return none, err
	}
	old := stop - start + 1
	if newSectors == GrowToEnd {
		newSectors = newLast - start + 1
	}
	if newSectors < old {
		return none, fmt.Errorf("%w: %d sectors to %d", ErrShrink, old, newSectors)
	}
	// Compared before adding, so that a huge newSectors cannot wrap around.
	if newSectors > newLast-start+1 {
		return none, fmt.Errorf("%w: %d sectors from %d, last usable is %d", ErrBeyondDevice, newSectors, start, newLast)
	}

	le := binary.LittleEndian
	array := bytes.Clone(src.array)
	used := uint64(sh.num) * uint64(sh.esize)
	clear(array[used:])
	le.PutUint64(array[uint64(index)*uint64(sh.esize)+40:], start+newSectors-1)
	sum := crc32.ChecksumIEEE(array[:used])

	header := func(my, alt, entries uint64, arrayCRC uint32) []byte {
		s := bytes.Clone(sh.sector)
		le.PutUint64(s[24:], my)
		le.PutUint64(s[32:], alt)
		le.PutUint64(s[48:], newLast)
		le.PutUint64(s[72:], entries)
		le.PutUint32(s[88:], arrayCRC)
		le.PutUint32(s[16:], headerCRC(s, sh.size))
		return s
	}
	newMBR := bytes.Clone(mbr)
	growProtective(newMBR, pmbr, newAlt)

	g := Growth{
		Index: index, SectorSize: sectorSize, StartLBA: start,
		OldSectors: old, NewSectors: newSectors,
		OldBackupLBA: ph.alt, NewBackupLBA: newAlt, planned: true,
	}
	type step struct {
		what string
		lba  uint64
		data []byte
	}
	steps := []step{
		{"backup entries", newAlt - n, array},
		{"backup header", newAlt, header(newAlt, 1, newAlt-n, sum)},
		{"primary entries", ph.entries, array},
		{"primary header", 1, header(1, newAlt, ph.entries, sum)},
		{"protective MBR", 0, newMBR},
	}
	// Before the primary array is touched, the still valid primary is made to
	// name the new backup. FreeBSD looks for the backup only where the primary
	// header says, and a disk grown by less than the backup area has already
	// lost the old one to step 1.
	if ph.arrayCRC != sum {
		steps = slices.Insert(steps, 2, step{"primary header, old entries", 1,
			header(1, newAlt, ph.entries, ph.arrayCRC)})
	}
	for _, w := range steps {
		have, err := d.read(w.lba, uint64(len(w.data)/sectorSize))
		if err != nil {
			return none, err
		}
		if bytes.Equal(have, w.data) {
			continue
		}
		// With a damaged primary array the backup is the only good copy: it
		// must not be rewritten, so the request must be the one that made it.
		if !p.ok && w.lba > newLast {
			return none, fmt.Errorf("%w: an interrupted growth can only be completed with the same size", ErrCorrupt)
		}
		g.writes = append(g.writes, gptWrite{w.what, int64(w.lba) * int64(sectorSize), w.data})
	}
	return g, nil
}

// source checks the backup table against the primary and returns the copy the
// plan is derived from: the primary, or the new backup when an interrupted
// [Growth.Apply] left the primary array half written.
func (d device) source(p *gptCopy, end uint64) (*gptCopy, error) {
	ph := p.hdr
	// tail is what the last sector of the device holds now.
	tail, err := d.copyAt(end)
	if err != nil {
		return nil, err
	}
	newer := tail.valid() && tail.hdr.alt == 1 && tail.hdr.sameDisk(ph) && tail.hdr.last >= ph.last

	if !p.ok {
		// Only our own step 4 leaves a primary header describing another
		// array than a newer, complete backup.
		if newer && tail.hdr.arrayCRC != ph.arrayCRC {
			return tail, nil
		}
		return nil, fmt.Errorf("%w: primary entry array checksum", ErrCorrupt)
	}

	old, err := d.copyAt(ph.alt)
	if err != nil {
		return nil, err
	}
	agrees := old.valid() && old.hdr.alt == 1 && old.hdr.sameDisk(ph) &&
		old.hdr.last == ph.last && old.hdr.arrayCRC == ph.arrayCRC
	switch {
	case agrees:
		return p, nil
	// Step 2 was done: the new backup differs from the primary by one grown
	// partition.
	case newer && grownFrom(p, tail):
		return p, nil
	}
	n := ph.arraySectors()
	if old == nil {
		// Step 1 on a disk grown by less than a backup table: the new array
		// lies over the old header.
		if ph.alt < end && end-n <= ph.alt {
			return p, nil
		}
		return nil, fmt.Errorf("%w: no valid backup header at sector %d", ErrCorrupt, ph.alt)
	}
	// Step 1: the old header is untouched and its array partly overwritten.
	if !old.ok && old.hdr.alt == 1 && old.hdr.sameDisk(ph) && end-n < old.hdr.entries+n {
		return p, nil
	}
	return nil, fmt.Errorf("%w: primary and backup disagree", ErrCorrupt)
}

// grownFrom reports whether b's array is a's with at most one partition
// ending later.
func grownFrom(a, b *gptCopy) bool {
	le := binary.LittleEndian
	size := int(a.hdr.esize)
	changed := 0
	for i := 0; i < int(a.hdr.num); i++ {
		x, y := a.array[i*size:(i+1)*size], b.array[i*size:(i+1)*size]
		if bytes.Equal(x, y) {
			continue
		}
		changed++
		if !bytes.Equal(x[:40], y[:40]) || !bytes.Equal(x[48:], y[48:]) ||
			le.Uint64(y[40:]) < le.Uint64(x[40:]) {
			return false
		}
	}
	return changed <= 1
}

// checkEntries validates every used entry of c and returns the range of the
// one at index, which must be the last on the disk.
func checkEntries(c *gptCopy, index int) (start, stop uint64, err error) {
	h := c.hdr
	le := binary.LittleEndian
	type span struct {
		i           int
		first, last uint64
	}
	var used []span
	var target *span
	for i := 0; i < int(h.num); i++ {
		e := c.array[i*int(h.esize):]
		if [16]byte(e[:16]) == zeroGUID {
			continue
		}
		s := span{i, le.Uint64(e[32:]), le.Uint64(e[40:])}
		if s.first < h.first || s.last < s.first || s.last > h.last {
			return 0, 0, fmt.Errorf("%w: partition %d [%d,%d] outside [%d,%d]",
				ErrMalformed, i, s.first, s.last, h.first, h.last)
		}
		for _, o := range used {
			if s.first <= o.last && o.first <= s.last {
				return 0, 0, fmt.Errorf("%w: entries %d and %d", ErrOverlap, o.i, i)
			}
		}
		used = append(used, s)
		if i == index {
			target = &used[len(used)-1]
			start, stop = s.first, s.last
		}
	}
	if target == nil {
		return 0, 0, fmt.Errorf("%w: entry %d is unused", ErrNotFound, index)
	}
	for _, o := range used {
		if o.first > start {
			return 0, 0, fmt.Errorf("%w: entry %d follows entry %d", ErrNotLast, o.i, index)
		}
	}
	return start, stop, nil
}

// protectiveEntry returns the slot of the single 0xEE entry. Other entries are
// accepted (a hybrid MBR) and are never written.
func protectiveEntry(mbr []byte) (int, error) {
	if mbr[510] != 0x55 || mbr[511] != 0xAA {
		return 0, fmt.Errorf("%w: no MBR signature", ErrNoTable)
	}
	found := -1
	for i := 0; i < 4; i++ {
		if mbr[mbrTableOffset+i*mbrEntrySize+4] != typeProtective {
			continue
		}
		if found >= 0 {
			return 0, fmt.Errorf("%w: two 0xEE entries", ErrMalformed)
		}
		found = i
	}
	if found < 0 {
		return 0, fmt.Errorf("%w: no 0xEE entry in the MBR", ErrMalformed)
	}
	return found, nil
}

// growProtective sets the size of the 0xEE entry to reach sector end, unless
// it does not start at sector 1 or would then overlap another entry.
func growProtective(mbr []byte, slot int, end uint64) {
	le := binary.LittleEndian
	e := mbr[mbrTableOffset+slot*mbrEntrySize:]
	size := min(end, math.MaxUint32)
	if le.Uint32(e[8:]) != 1 {
		return
	}
	for i := 0; i < 4; i++ {
		o := mbr[mbrTableOffset+i*mbrEntrySize:]
		if i != slot && o[4] != 0 && uint64(le.Uint32(o[8:])) <= size {
			return
		}
	}
	le.PutUint32(e[12:], uint32(size))
}
