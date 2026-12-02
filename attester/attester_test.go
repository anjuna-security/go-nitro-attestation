package attester

import (
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anjuna-security/go-nitro-attestation/verifier"
)

//go:embed testdata/sample_prod_doc.bin
var testReport []byte

//go:embed testdata/sample_attestation_doc_full.bin
var sampleAttestationDocFull []byte // Attestation report with user data, public key, and nonce

var (
	sampleAttestationDocFullPubkey = []byte(`-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoiDRmwIE4P15dqsezOZd
GyyaJ+irhcP1kE1MOyChcPVX3Wf0vh7egcHvQLg8bP6VjzY7cesRuC5Mh1fcmtFt
aTaBzB+HW9Rnt5gCaZOBOZFq4Gadn22n7r1Q9VtrLepg9C1YFLiK3XMCD/ATQXKl
XF3RaMyGulTEBi1B2BRFmt17VZ/lyQgtUZ5o1HdpJUjzLDY/xU0L75UdxtPc0ceN
jWp6/GNT/PZBwcmWPGukbTisFyo092W1nPZRDJ1jT4NoVvSoHE1vwCAVeQSxsntM
fBRkLc5MCMAVYbIaImjyRASycd3dkhJ0Irz58sKOzHHDZRnFkk7RsdXnfZqXJa8h
VQIDAQAB
-----END PUBLIC KEY-----`)
)

var (
	sampleAttestationUserData  = []byte("Hello World!\n")
	sampleAttestationUserNonce = []byte("Nonce\n")
)

// set sets variable to value for the rest of the test.
func set(t *testing.T, variable *string, value string) {
	old := *variable
	*variable = value
	t.Cleanup(func() { *variable = old })
}

// newSocketPath returns a path for a socket in a new directory under os.TempDir(), as
// t.TempDir() includes the test's name and can exceed a socket path's 108-byte limit.
func newSocketPath(t *testing.T) string {
	dir, err := os.MkdirTemp("", "attester")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "attestation.sock")
}

// serveOnSocket serves handler on a new socket, which GetAttestationReport then uses.
func serveOnSocket(t *testing.T, handler http.HandlerFunc) {
	path := newSocketPath(t)
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	server := httptest.NewUnstartedServer(handler)
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	set(t, &socketPath, path)
}

// serveOnLegacyAddress serves handler over TCP, which GetAttestationReport uses when there is no
// socket.
func serveOnLegacyAddress(t *testing.T, handler http.HandlerFunc) {
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	set(t, &legacyAddress, server.Listener.Addr().String())
}

// closedAddress returns the address of a TCP port that nothing listens on.
func closedAddress(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener.Close()
	return listener.Addr().String()
}

func TestGetAttestationReport(t *testing.T) {
	expectedData := []byte("")
	set(t, &socketPath, newSocketPath(t))
	set(t, &legacyAddress, closedAddress(t))

	// no socket, and nothing at the legacy address
	docReader, err := GetAttestationReport(nil, nil, nil)
	require.Error(t, err)
	require.Nil(t, docReader)

	serveOnSocket(t, func(w http.ResponseWriter, r *http.Request) {
		b64UserData := r.URL.Query().Get("userData")
		data, err := base64.URLEncoding.DecodeString(b64UserData)
		require.NoError(t, err)
		require.Equal(t, expectedData, data)
		w.Write(testReport)
	})

	docReader, err = GetAttestationReport(nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, docReader)

	doc, err := verifier.NewSignedAttestationReport(docReader)
	require.NoError(t, err)
	require.NotNil(t, doc)
	require.NotEmpty(t, doc.Document.PCRs)
	require.NotEmpty(t, doc.Document.PCRs[0])

	// valid user data encoding
	expectedData, _ = base64.StdEncoding.DecodeString("SGVsbG8gV29ybGQhCg==")
	docReader, err = GetAttestationReport(nil, expectedData, nil)
	require.NoError(t, err)

	report, err := verifier.NewSignedAttestationReport(docReader)
	require.NoError(t, err)
	require.NotNil(t, report)

	pcrs := verifier.ConvertPCRsToHex(report.Document.PCRs)
	require.NotEmpty(t, pcrs)

	require.Equal(t, expectedData, report.Document.UserData)
}

func TestGetAttestationReportFull(t *testing.T) {
	expectedPublicKey := []byte{}
	expectedUserData := []byte{}
	expectedUserNonce := []byte{}
	serveOnSocket(t, func(w http.ResponseWriter, r *http.Request) {
		asn1PublicKey, err := base64.URLEncoding.DecodeString(r.URL.Query().Get("publicKey"))
		require.NoError(t, err)
		require.Equal(t, expectedPublicKey, asn1PublicKey)

		userData, err := base64.URLEncoding.DecodeString(r.URL.Query().Get("userData"))
		require.NoError(t, err)
		require.Equal(t, expectedUserData, userData)

		nonce, err := base64.URLEncoding.DecodeString(r.URL.Query().Get("nonce"))
		require.NoError(t, err)
		require.Equal(t, expectedUserNonce, nonce)

		w.Write(sampleAttestationDocFull)
	})

	// Test with no parameters
	_, err := GetAttestationReport(nil, nil, nil)
	require.NoError(t, err)

	der, _ := pem.Decode(sampleAttestationDocFullPubkey)
	require.NotNil(t, der)
	expectedPublicKey = der.Bytes

	// Test with public key only
	_, err = GetAttestationReport(expectedPublicKey, nil, nil)
	require.NoError(t, err)

	expectedUserData = []byte(sampleAttestationUserData)

	// Test with public key and userData only
	_, err = GetAttestationReport(expectedPublicKey, expectedUserData, nil)
	require.NoError(t, err)

	expectedUserNonce = []byte(sampleAttestationUserNonce)

	// Full test with all parameters
	docReader, err := GetAttestationReport(expectedPublicKey, expectedUserData, expectedUserNonce)
	require.NoError(t, err)

	report, err := verifier.NewSignedAttestationReport(docReader)
	require.NoError(t, err)
	require.NotNil(t, report)

	pcrs := verifier.ConvertPCRsToHex(report.Document.PCRs)
	require.NotEmpty(t, pcrs)

	require.Equal(t, expectedPublicKey, report.Document.UserPublicKey)
	require.Equal(t, sampleAttestationUserData, report.Document.UserData)
	require.Equal(t, sampleAttestationUserNonce, report.Document.UserNonce)
}

func TestGetAttestationReportErrors(t *testing.T) {
	for _, test := range []struct {
		name           string
		responseStatus int
		responseBody   []byte
		expectedError  string
	}{{
		name:           "WellFormedError",
		responseStatus: http.StatusUnauthorized,
		responseBody:   []byte(`{"error": "test error"}`),
		expectedError:  "test error",
	}, {
		name:           "EmptyResponse",
		responseStatus: http.StatusRequestTimeout,
		responseBody:   nil,
		expectedError:  http.StatusText(http.StatusRequestTimeout),
	}, {
		name:           "ResponseWithoutErrorField",
		responseStatus: http.StatusBadRequest,
		responseBody:   []byte(`{"message": "not an error"}`),
		expectedError:  http.StatusText(http.StatusBadRequest),
	}} {
		t.Run(test.name, func(t *testing.T) {
			serveOnSocket(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.responseStatus)
				w.Header().Set("Content-Type", "application/json")
				_, err := w.Write(test.responseBody)
				require.NoError(t, err)
			})

			docReader, err := GetAttestationReport(nil, nil, nil)
			assert.ErrorContains(t, err, test.expectedError)
			assert.Nil(t, docReader)
		})
	}
}

func TestGetAttestationReportPrefersTheSocket(t *testing.T) {
	serveOnSocket(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(testReport)
	})
	serveOnLegacyAddress(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("requested the legacy address while the socket exists")
	})

	docReader, err := GetAttestationReport(nil, nil, nil)
	require.NoError(t, err)
	defer docReader.Close()
}

func TestGetAttestationReportFallsBackToTheLegacyAddress(t *testing.T) {
	set(t, &socketPath, newSocketPath(t))
	serveOnLegacyAddress(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write(testReport)
	})

	docReader, err := GetAttestationReport(nil, nil, nil)
	require.NoError(t, err)
	defer docReader.Close()

	report, err := verifier.NewSignedAttestationReport(docReader)
	require.NoError(t, err)
	require.NotEmpty(t, report.Document.PCRs)
}

func TestGetAttestationReportDoesNotFallBackWhenTheSocketFails(t *testing.T) {
	path := newSocketPath(t)
	require.NoError(t, os.WriteFile(path, nil, 0666))
	set(t, &socketPath, path)
	serveOnLegacyAddress(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("requested the legacy address while the socket exists")
	})

	docReader, err := GetAttestationReport(nil, nil, nil)
	require.ErrorContains(t, err, "failed to get attestation report")
	require.Nil(t, docReader)
}
