//go:build netbsd

package gpt

import (
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func attach(t *testing.T, img string) {
	t.Helper()
	run(t, "vnconfig", "vnd0", img)
	t.Cleanup(func() { _ = exec.Command("vnconfig", "-u", "vnd0").Run() }) // already undone on success
	// The kernel may have made them already; listwedges is what counts.
	out, err := exec.Command("dkctl", "vnd0", "makewedges").CombinedOutput()
	t.Logf("dkctl makewedges: %s %v", out, err)
}

func detach(t *testing.T) {
	t.Helper()
	run(t, "vnconfig", "-u", "vnd0")
}

// wedge returns the device and size of the wedge with this label.
func wedge(t *testing.T, label string) (string, uint64) {
	t.Helper()
	out := run(t, "dkctl", "vnd0", "listwedges")
	m := regexp.MustCompile(`(dk\d+): ` + label + `, (\d+) blocks at`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no wedge %q", label)
	}
	n, err := strconv.ParseUint(m[2], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return m[1], n
}

// clean fails if gpt(8) complains about the table it just showed.
func clean(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"recover", "Corrupt", "Suspicious", "No primary", "No secondary", "Bogus"} {
		if strings.Contains(out, bad) {
			t.Fatalf("gpt(8) complains: %q", bad)
		}
	}
}

func TestNetBSD(t *testing.T) {
	needVM(t)
	img := image(t)
	attach(t, img)
	run(t, "gpt", "create", "vnd0")
	run(t, "gpt", "add", "-a", "1m", "-s", "64m", "-t", "ffs", "-l", "one", "vnd0")
	run(t, "gpt", "add", "-a", "1m", "-t", "ffs", "-l", "two", "vnd0")
	want := content(t)
	for _, label := range []string{"one", "two"} {
		dk, _ := wedge(t, label)
		run(t, "newfs", "-O", "1", "/dev/r"+dk)
		writeFile(t, "/dev/"+dk, want)
	}
	detach(t)

	truncate(t, img, newSize)
	// The control, for the log: what gpt(8) says before the library ran.
	attach(t, img)
	run(t, "gpt", "show", "vnd0")
	detach(t)

	g := growImage(t, img, 512, 1)

	attach(t, img)
	clean(t, run(t, "gpt", "show", "vnd0"))
	one, _ := wedge(t, "one")
	two, size := wedge(t, "two")
	if size != g.NewSectors {
		t.Fatalf("wedge of %d sectors, plan %d", size, g.NewSectors)
	}
	checkFile(t, "/dev/"+one, want)
	checkFile(t, "/dev/"+two, want)
	run(t, "resize_ffs", "-y", "/dev/r"+two)
	fsck(t, "/dev/r"+two)
	if kib := checkFile(t, "/dev/"+two, want); kib < 350*1024 {
		t.Fatalf("filesystem of %d KiB did not grow", kib)
	}
	detach(t)
	t.Log("PASS-ORACLE netbsd ss=512: gpt show clean, data kept, resize_ffs and fsck clean")
}

// The hybrid MBR of NetBSD's arm64 images, made the way their mkimage does.
func TestNetBSDHybrid(t *testing.T) {
	needVM(t)
	img := image(t)
	// gpt(8) takes the device last; mkimage's "device command" order is that
	// of the build host's nbgpt.
	run(t, "gpt", "-H", "create", "-p", "16", img)
	run(t, "gpt", "-H", "add", "-b", "32768", "-s", "65536", "-l", "EFI", "-t", "efi", img)
	run(t, "gpt", "-H", "add", "-b", "98304", "-l", "netbsd-root", "-t", "ffs", img)
	run(t, "fdisk", "-f", "-g", "-u", "-0", "-a", "-s", "12/32768/65536", "-F", img)
	run(t, "fdisk", "-f", "-g", "-u", "-3", "-s", "238/1/32767", "-F", img)
	run(t, "fdisk", "-F", img)
	mbr := func() []byte {
		b, err := os.ReadFile(img)
		if err != nil {
			t.Fatal(err)
		}
		return b[:512]
	}
	before := mbr()

	truncate(t, img, newSize)
	g := growImage(t, img, 512, 1)

	if !bytes.Equal(mbr(), before) {
		t.Fatalf("hybrid MBR changed:\n%x\n%x", before[446:], mbr()[446:])
	}
	out := run(t, "gpt", "-H", "show", img)
	clean(t, out)
	if !strings.Contains(out, strconv.FormatUint(g.NewSectors, 10)) {
		t.Fatal("gpt(8) does not show the new size")
	}
	run(t, "fdisk", "-F", img)
	t.Log("PASS-ORACLE netbsd hybrid: MBR untouched, gpt -H show clean")
}
