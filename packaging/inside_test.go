package packaging

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gmb-lib/go-asice"
)

// signedWhole is a container whose one signature covers every file.
func signedWhole(t *testing.T, files ...asice.File) []byte {
	t.Helper()
	c, err := asice.BuildContainer(files, []asice.File{{Name: "s1.xml", Data: makeXAdES(files)}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	return c
}

// unpackedSize is what the entries of an archive in a folder unpack to.
func unpackedSize(t *testing.T, archive []byte, folder string) (size int64) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, folder) {
			size += int64(f.UncompressedSize64)
		}
	}

	return size
}

// All inner containers share one bound: what one of them unpacks is gone for the
// next, also when it was more than was left. What is read as XML has its own.
func TestInnerContainersShareOneBound(t *testing.T) {
	c := signedWhole(t, asice.File{Name: "a.txt", Data: make([]byte, 100_000)})
	all, xml := unpackedSize(t, c, ""), unpackedSize(t, c, "META-INF/")
	ample := newInsideRoom()

	for _, tt := range []struct {
		name  string
		room  insideRoom
		spent func(insideRoom) int64
	}{
		{"of everything", insideRoom{unpacked: 2*all + all/2, read: ample.read}, func(r insideRoom) int64 { return r.unpacked }},
		{"of what is read", insideRoom{unpacked: ample.unpacked, read: 2*xml + xml/2}, func(r insideRoom) int64 { return r.read }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for i, want := range []bool{false, false, true, true} {
				if got := holdsUnsigned(c, &tt.room); got != want {
					t.Fatalf("container %d: marked = %v, want %v", i, got, want)
				}
			}
			if left := tt.spent(tt.room); left > 0 {
				t.Fatalf("%d bytes left after a container that did not fit", left)
			}
		})
	}
	if holdsUnsigned(c, &insideRoom{unpacked: all, read: xml}) {
		t.Fatal("a container that fits exactly is marked")
	}
}

// The library unpacks a file to its end whatever the archive says of its size.
// Here it is never asked: the size is found wrong within what the archive says.
func TestInnerContainerThatUnderstatesASizeIsNotUnpacked(t *testing.T) {
	const actual = 50 << 20
	c := signedWhole(t, asice.File{Name: "a.txt", Data: make([]byte, actual)})
	is, says := binary.LittleEndian.AppendUint32(nil, actual), binary.LittleEndian.AppendUint32(nil, 10)
	if bytes.Count(c, is) < 2 {
		t.Fatal("the size is not where it was looked for")
	}
	c = bytes.ReplaceAll(c, is, says)

	room := newInsideRoom()
	if !holdsUnsigned(c, room) {
		t.Fatal("not marked")
	}
	if used := newInsideRoom().unpacked - room.unpacked; used > 1<<20 {
		t.Fatalf("%d bytes were unpacked", used)
	}
}

func TestInnerContainerWithTooManyFilesIsMarked(t *testing.T) {
	many := func(n int, signed bool) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for i := range n {
			if _, err := zw.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("META-INF/signature/%d", i)}); err != nil {
				t.Fatal(err)
			}
		}
		if signed {
			w, err := zw.Create("META-INF/signatures0.xml")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write(makeXAdES(nil))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}

		return buf.Bytes()
	}

	for _, tt := range []struct {
		name string
		data []byte
		want bool
	}{
		{"a signed one with more files than a container may have", many(asice.DefaultLimits.MaxEntries, true), true},
		{"a ZIP that is no container, with as many", many(asice.DefaultLimits.MaxEntries+1, false), false},
		{"more than are listed at all", many(maxListed+1, false), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			room := newInsideRoom()
			if got := holdsUnsigned(tt.data, room); got != tt.want {
				t.Fatalf("marked = %v, want %v", got, tt.want)
			}
			if *room != *newInsideRoom() {
				t.Fatal("something was unpacked")
			}
		})
	}
}

// relisted writes the archive with another directory at its end. change gets the
// directory's entries; the files in front of it stay.
func relisted(t *testing.T, archive []byte, change func(entries [][]byte) [][]byte) []byte {
	t.Helper()
	end := bytes.LastIndex(archive, []byte("PK\x05\x06"))
	at := int(binary.LittleEndian.Uint32(archive[end+16:]))
	var entries [][]byte
	for rest := archive[at:end]; len(rest) > 0; {
		n := 46 + int(binary.LittleEndian.Uint16(rest[28:])) + int(binary.LittleEndian.Uint16(rest[30:])) + int(binary.LittleEndian.Uint16(rest[32:]))
		entries, rest = append(entries, bytes.Clone(rest[:n])), rest[n:]
	}
	entries = change(entries)

	directory, closing := bytes.Join(entries, nil), bytes.Clone(archive[end:])
	binary.LittleEndian.PutUint16(closing[8:], uint16(len(entries)))
	binary.LittleEndian.PutUint16(closing[10:], uint16(len(entries)))
	binary.LittleEndian.PutUint32(closing[12:], uint32(len(directory)))

	return slices.Concat(archive[:at], directory, closing)
}

// A ZIP names its files in front of each one and in the directory at its end. A
// container whose directory does not show the signature, or shows no container at
// all, is one to a program that reads from the front.
func TestInnerContainerWhoseDirectoryHidesItIsMarked(t *testing.T) {
	signed, added := asice.File{Name: "a.txt", Data: []byte("a")}, asice.File{Name: "b.txt", Data: []byte("b")}
	c, err := asice.BuildContainer([]asice.File{signed}, []asice.File{{Name: "s1.xml", Data: makeXAdES([]asice.File{signed})}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := asice.BuildUnsigned([]asice.File{signed, added})
	if err != nil {
		t.Fatal(err)
	}
	isSignature := func(entry []byte) bool { return bytes.Contains(entry, []byte("signature")) }

	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"the signature has another name in the directory", relisted(t, c, func(entries [][]byte) [][]byte {
			for i := range entries {
				entries[i] = bytes.ReplaceAll(entries[i], []byte("signature"), []byte("segnature"))
			}

			return entries
		})},
		{"the signature is not in the directory", relisted(t, c, func(entries [][]byte) [][]byte {
			return slices.DeleteFunc(entries, isSignature)
		})},
		{"a container without a signature stands behind it", slices.Concat(c, unsigned)},
		{"an ordinary ZIP stands behind it", slices.Concat(c, plainZip(t))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			zr, err := zip.NewReader(bytes.NewReader(tt.data), int64(len(tt.data)))
			if err != nil {
				t.Fatal(err)
			}
			if hasSignatureFile(zr) {
				t.Fatal("the directory shows the signature")
			}
			if !holdsUnsigned(tt.data, newInsideRoom()) {
				t.Fatal("not marked")
			}
		})
	}
	if holdsUnsigned(unsigned, newInsideRoom()) || holdsUnsigned(slices.Concat(plainZip(t), []byte("META-INF/ signature")), newInsideRoom()) {
		t.Fatal("marked without a signature")
	}
}

// One packed file listed many times would be unpacked as often, and one that
// unpacks to nothing takes no room.
func TestInnerContainerThatListsAFileAgainIsNotUnpacked(t *testing.T) {
	noise := make([]byte, 10_000)
	_, _ = rand.Read(noise)
	c := relisted(t, signedWhole(t, asice.File{Name: "a.bin", Data: noise}), func(entries [][]byte) [][]byte {
		for len(entries) < asice.DefaultLimits.MaxEntries {
			entries = append(entries, entries[1])
		}

		return entries
	})

	room := newInsideRoom()
	if !holdsUnsigned(c, room) {
		t.Fatal("not marked")
	}
	if *room != *newInsideRoom() {
		t.Fatal("something was unpacked")
	}
}
