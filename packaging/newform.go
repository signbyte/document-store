package packaging

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"math"

	"github.com/gmb-lib/go-asice"
)

// ErrUnreadableSignatures is returned for a new form of a container whose
// signatures cannot be read, while those of the stored one can.
var ErrUnreadableSignatures = errors.New("the signatures of the new file cannot be read")

// CheckBounds refuses (ErrTooLarge) a container that is over a bound it is read
// under, whose files could not be handed out. Any other fault passes: the call
// that reads the container reports it.
func CheckBounds(container []byte) error {
	_, err := asice.DataObjects(container)
	if err == nil {
		_, err = asice.Coverage(container)
	}
	switch {
	case errors.Is(err, asice.ErrTooLarge):
		return err
	case errors.Is(err, asice.ErrTooManyEntries), errors.Is(err, asice.ErrTooManySignatures):
		return fmt.Errorf("%w: %w", ErrTooLarge, err)
	default:
		return nil
	}
}

// CheckNewSignatures refuses a new form of a container that brings in a
// signature naming a file by SHA-1 (ErrSHA1Digest). The signatures that stood
// before are not judged. A new form whose signatures cannot be read, where those
// of the stored one can, is refused too: what it brings in cannot be told.
func CheckNewSignatures(current, next []byte) error {
	before, berr := countSHA1(current)
	after, err := countSHA1(next)
	switch {
	case err != nil && berr == nil:
		return ErrUnreadableSignatures
	case after > before:
		return ErrSHA1Digest
	default:
		return nil
	}
}

// countSHA1 counts the signatures of a container that name a file by SHA-1.
func countSHA1(container []byte) (int, error) {
	alone, err := signaturesAlone(container)
	if err != nil {
		return 0, err
	}
	// Without the bounds on the count of elements and signatures, so that a
	// container stored over them is still judged; the bytes are bounded above.
	_, signatures, _, err := asice.Inspect(alone, asice.WithLimits(asice.Limits{
		MaxXMLElements: math.MaxInt32, MaxSignatures: math.MaxInt32,
	}))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range signatures {
		for _, ref := range s.References {
			if ref.Algorithm == sha1Method {
				n++

				break
			}
		}
	}

	return n, nil
}

// signaturesAlone is the signature files of a container in an archive of the
// ordinary shape. A new form may order and pack its entries another way, which
// the library does not open, and only the signatures are asked about.
func signaturesAlone(container []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(container), int64(len(container)))
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	put := func(name string, data []byte) error {
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(data),
			CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data)),
		})
		if err != nil {
			return err
		}
		_, err = w.Write(data)

		return err
	}
	if err := put("mimetype", []byte(MimeType)); err != nil {
		return nil, err
	}

	left := maxSignatureFile
	for _, f := range zr.File {
		if !asice.IsSignatureFile(f.Name) {
			continue
		}
		var held bytes.Buffer
		n, err := unpack(f, &held, left)
		if err != nil {
			return nil, err
		}
		left -= n
		if err := put(f.Name, held.Bytes()); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}
