# gpt

[![Go Reference](https://pkg.go.dev/badge/github.com/go-volumes/gpt.svg)](https://pkg.go.dev/github.com/go-volumes/gpt)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENSE)
[![CI](https://github.com/go-volumes/gpt/actions/workflows/ci.yml/badge.svg)](https://github.com/go-volumes/gpt/actions/workflows/ci.yml)

A hardened **GPT / MBR partition-table parser** in pure Go (`CGO_ENABLED=0`,
stdlib-only), which can also grow one partition:
[MBR](#growing-an-mbr-partition) or [GPT](#growing-a-gpt-partition).

`gpt` is the single, neutral partition-table reader for the
[go-volumes](https://github.com/go-volumes) block stack — shared by the
go-filesystems drivers and (later) go-bootloaders, replacing the duplicated and
individually buggy copies those projects used to carry.

It parses **untrusted** on-disk images, so every length, count, and offset is
validated before use: the partition-entry size and count are capped, the
entry-array LBA and every partition's start and length are checked against the
device size, all offset arithmetic is done in `int64` to reject overflow, and a
truncated or short header returns an error instead of panicking. It never
auto-follows nonsensical geometry.

Reading assumes 512-byte logical sectors (matching `hdiutil`, `mkfs`, `newfs_*`,
and `parted` defaults); only [`PlanGrow`](#growing-a-gpt-partition) takes the
sector size.

## Usage

```go
import "github.com/go-volumes/gpt"

// r is any io.ReaderAt over the raw device/image; deviceSize is its length.
parts, err := gpt.List(r, deviceSize)
if err != nil {
    return err // errors.Is(err, gpt.ErrGPT)
}
for _, p := range parts {
    fmt.Printf("[%d] %s %q start=%d len=%d\n",
        p.Index, p.Scheme, p.Name, p.StartOffset, p.Length)
}

// Convenience selectors:
p, err := gpt.First(r, deviceSize)
p, err = gpt.ByIndex(r, deviceSize, 0)
p, err = gpt.ByType(r, deviceSize, gpt.LinuxFilesystemGUID)
```

## Growing an MBR partition

Enlarging a single MBR entry in place, for a disk that has become larger than
the image on it.

```go
plan, err := gpt.PlanGrowMBR(r, deviceSize, index, newSectors,
    gpt.Geometry{Heads: 255, Sectors: 63}) // validates, writes nothing
if err != nil {
    return err // e.g. errors.Is(err, gpt.ErrOverlap)
}
err = plan.Apply(w) // one 512-byte write at offset 0
```

Only the entry's size and ending CHS address change; the start, the boot code
and every other byte are written back as read. The CHS encoding follows
OpenBSD's `fdisk` (an address that does not fit becomes 1023/254/63).

Refused, each with its own error: a GPT header or protective `0xEE` entry, an
extended partition, a shrink, an end beyond the device or beyond 32-bit sector
numbers, an overlap with another entry, an unused or malformed entry. The
filesystem inside any partition is out of scope.

`Apply` takes only a plan that `PlanGrowMBR` returned: a zero, hand-built or
decoded `MBRGrowth` is refused with `ErrUnplanned`. Sectors are assumed to be
512 bytes; check the device's sector size before calling. An MBR cannot reach
past 2 TiB and a larger request is refused, not reduced: on a larger disk, cap
the new size at `math.MaxUint32 - start`.

## Growing a GPT partition

For a disk that has become larger than the image on it: the backup header and
entry array move to the new end of the disk, and one partition, which must be
physically last, is extended.

```go
plan, err := gpt.PlanGrow(r, deviceSize, 512, index, gpt.GrowToEnd) // writes nothing
if err != nil {
    return err // e.g. errors.Is(err, gpt.ErrNotLast)
}
if plan.Changed() {
    err = plan.Apply(w) // w should be an *os.File, or have a Sync method
}
```

`sectorSize` is the logical sector size of the device, 512 or 4096. It is never
guessed. `index` is the zero-based entry number.

Kept as read: disk and partition GUIDs, types, attributes, names, every other
entry, the MBR boot code. Updated: `AlternateLBA`, `LastUsableLBA`, the last LBA
of the chosen entry, both CRCs, and the size of the `0xEE` entry of the MBR.
Hybrid MBRs are accepted (NetBSD arm64 images have a FAT entry first and `0xEE`
fourth): only the `0xEE` entry changes.

Write order: backup entries, backup header, primary header (naming the new
backup, still with the old entries), primary entries, primary header,
protective MBR, with a `Sync` after each step when the writer has one. The tests
fail every write at every torn length and find, each time, a valid copy where
FreeBSD looks for one. Planning again with the same size finishes the job. This
relies on the order reaching the disk: `Apply` needs a writer with `Sync` to
mean anything after a power cut.

Limits of an interrupted run:

- While the primary entries are rewritten and until the last primary header is
  written, only the backup is valid. Linux ignores it unless booted with `gpt`,
  so a BIOS-booted Linux guest may find no partitions and not restart to resume:
  finish from another system. EDK2 firmware repairs the primary by itself.
- Resume before enlarging the disk again, or `PlanGrow` may answer
  `ErrCorrupt`; use the system's recovery tool then.

The backup area is as large as the entry array, so a table with fewer than 128
entries keeps less than 16 KiB for it.

Refused: a bad primary header; a bad or differing primary array or backup that
neither the growth of the disk nor an interrupted run explains (a damaged old
backup that looks like a half-written new one is rewritten from the valid
primary); overlapping entries, a partition that is not last, a shrink, an end
beyond the usable area, a plan not made by `PlanGrow`.

On a **running FreeBSD**, GEOM refuses raw writes to a disk in use: use
`gpart recover`, `gpart resize -i N` and `gpart commit` there. This package is
for offline images and for reading. On a running NetBSD the kernel does not see
a new table by itself: re-read the wedges (`dkctl <disk> makewedges`) or use
`gpt`. The filesystem inside the partition is not grown (`growfs`, `resize_ffs`).

### What is proven where

| | parsed | grown | proven on the real system |
|---|---|---|---|
| FreeBSD GPT, 512 and 4096 | yes | yes | CI: `gpart` on `md(4)` |
| NetBSD GPT, 512 | yes | yes | CI: `gpt` on `vnd(4)` |
| NetBSD hybrid MBR, 512 | yes | yes | CI: `gpt -H` on `vnd(4)` |
| NetBSD GPT, 4096 | yes | yes | no: unit tests only |
| Other systems | yes | yes | no: unit tests only |

No cloud image was booted: the proof is on disks made by the systems' own tools.
