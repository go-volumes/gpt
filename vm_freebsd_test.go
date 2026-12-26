//go:build freebsd

package gpt

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// attach makes a memory disk of img and returns its name.
func attach(t *testing.T, img string, ss int) string {
	t.Helper()
	md := strings.TrimSpace(run(t, "mdconfig", "-a", "-t", "vnode", "-S", strconv.Itoa(ss), "-f", img))
	t.Cleanup(func() { _ = exec.Command("mdconfig", "-d", "-u", md).Run() }) // already undone on success
	return md
}

func detach(t *testing.T, md string) {
	t.Helper()
	run(t, "mdconfig", "-d", "-u", md)
}

// rows returns the lines of out with their fields separated by one space.
func rows(out string) []string {
	var r []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		r = append(r, strings.Join(strings.Fields(line), " "))
	}
	return r
}

func TestFreeBSD(t *testing.T) {
	needVM(t)
	for _, ss := range []int{512, 4096} {
		t.Run(strconv.Itoa(ss), func(t *testing.T) {
			img := image(t)
			md := attach(t, img, ss)
			run(t, "gpart", "create", "-s", "gpt", md)
			run(t, "gpart", "add", "-t", "freebsd-ufs", "-a", "1m", "-s", "64m", "-l", "one", md)
			run(t, "gpart", "add", "-t", "freebsd-ufs", "-a", "1m", "-l", "two", md)
			want := content(t)
			for _, p := range []string{"p1", "p2"} {
				run(t, "newfs", "/dev/"+md+p)
				writeFile(t, "/dev/"+md+p, want)
			}
			detach(t, md)

			truncate(t, img, newSize)
			// The control: without the library gpart(8) wants a repair.
			md = attach(t, img, ss)
			if out := run(t, "gpart", "show", md); !strings.Contains(out, "CORRUPT") {
				t.Fatal("gpart(8) does not see a grown disk as CORRUPT")
			}
			before := run(t, "gpart", "backup", md)
			detach(t, md)

			g := growImage(t, img, ss, 1)

			md = attach(t, img, ss)
			if out := run(t, "gpart", "show", md); strings.Contains(out, "CORRUPT") {
				t.Fatal("gpart(8) wants a repair")
			}
			if out := run(t, "gpart", "list", md); !strings.Contains(out, "state: OK") {
				t.Fatal("state is not OK")
			}
			// Only the size of the second partition differs.
			want2 := strconv.FormatUint(g.NewSectors, 10)
			// gpart(8) pads its columns to the widest value, so the fields are
			// compared, not the lines.
			old := rows(before)
			now := rows(run(t, "gpart", "backup", md))
			if len(old) != 3 || len(now) != 3 || old[0] != now[0] || old[1] != now[1] {
				t.Fatalf("table changed:\n%q\n%q", old, now)
			}
			a, b := strings.Fields(old[2]), strings.Fields(now[2])
			if len(b) < 4 || b[3] != want2 || a[2] != b[2] {
				t.Fatalf("partition 2: %q, then %q, want size %s", a, b, want2)
			}
			checkFile(t, "/dev/"+md+"p1", want)
			checkFile(t, "/dev/"+md+"p2", want)
			run(t, "growfs", "-y", "/dev/"+md+"p2")
			fsck(t, "/dev/"+md+"p2")
			if kib := checkFile(t, "/dev/"+md+"p2", want); kib < 350*1024 {
				t.Fatalf("filesystem of %d KiB did not grow", kib)
			}
			detach(t, md)
			t.Logf("PASS-ORACLE freebsd ss=%d: gpart show OK, data kept, growfs and fsck clean", ss)
		})
	}
}
