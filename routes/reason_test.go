package routes

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/signbyte/document-store/routes/response"
)

// The reason keeps the library's cause where it quotes no name, and drops
// whatever was put in front of it.
func TestTheReasonKeepsTheCauseAndNoName(t *testing.T) {
	tooLarge := fmt.Errorf("%w: more than 100000 XML elements and attributes", asice.ErrTooLarge)
	cases := []struct {
		err  error
		want string
	}{
		{tooLarge, tooLarge.Error()},
		{fmt.Errorf("META-INF/signatures-private.xml: %w", tooLarge), tooLarge.Error()},
		{fmt.Errorf("%w: %w: a file has a second size", asice.ErrInvalidContainer, asice.ErrAmbiguousArchive),
			asice.ErrAmbiguousArchive.Error() + ": a file has a second size"},
		{fmt.Errorf("%w: entry %q", asice.ErrTooLarge, "private.txt"), asice.ErrTooLarge.Error()},
		{fmt.Errorf("META-INF/signatures-private.xml: %w: more than 1", asice.ErrTooManySignatures),
			asice.ErrTooManySignatures.Error() + ": more than 1"},
		{fmt.Errorf("%w: %w", asice.ErrTooLarge,
			fmt.Errorf("META-INF/signatures-private.xml: %w: more than 1", asice.ErrTooManySignatures)),
			asice.ErrTooManySignatures.Error() + ": more than 1"},
		{fmt.Errorf("%w: new signature references 1 object(s), container holds 2 (%v)",
			asice.ErrSignatureTargetMismatch, []string{"private.txt"}), asice.ErrSignatureTargetMismatch.Error()},
	}

	for _, c := range cases {
		qt.Check(t, qt.Equals(why(c.err), c.want), qt.Commentf("%v", c.err))
	}
}

// What an upload is answered about signatures is what is stored.
func TestTheUploadAnswersWhatIsStoredAboutSignatures(t *testing.T) {
	docs := []asice.File{signedFile}
	n := newNamesApp(t)
	data := zipByHand(t, handEntry{signedFile.Name, signedFile.Data},
		handEntry{"META-INF/manifest.xml", []byte("<manifest/>")},
		handEntry{"META-INF/signatures0.xml", makeXAdES(t, "ONE", docs)})

	body, contentType := buildMultipart(t, nil, []fileEntry{{"file", "a.zip", data}})
	status, answer, _ := send(t, n, "POST", "/api/v1/documents", contentType, body)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated), qt.Commentf("%s", answer))
	var uploaded response.Ingested
	qt.Assert(t, qt.IsNil(json.Unmarshal([]byte(answer), &uploaded)))

	stored := readAs[response.Document](t, n.client, "/api/v1/documents/"+uploaded.ID)
	qt.Check(t, qt.Equals(stored.Kind, "container"))
	qt.Check(t, qt.IsTrue(uploaded.HasSignatures))
}
