package attester

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
)

// baseURL is what requests to anjuna-attestation-service are sent to. Its host only fills the
// Host header, as client's dialer decides where each request goes.
const baseURL = "http://localhost"

var (
	// socketPath is where anjuna-attestation-service listens inside the enclave.
	socketPath = "/anjuna-attestation.sock"
	// legacyAddress is where anjuna-attestation-service listens in enclaves built with an older
	// Anjuna Nitro Runtime, which have no socket.
	legacyAddress = "localhost:50123"
	// client reaches anjuna-attestation-service over socketPath, or over legacyAddress when there
	// is no socket.
	client = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				if _, err := os.Stat(socketPath); errors.Is(err, fs.ErrNotExist) {
					return dialer.DialContext(ctx, "tcp", legacyAddress)
				}
				return dialer.DialContext(ctx, "unix", socketPath)
			},
		},
	}
)

// GetAttestationReport requests a signed attestation document from anjuna-attestation-service
// inside the enclave, over its socket at /anjuna-attestation.sock. Enclaves built with an older
// Anjuna Nitro Runtime have no socket, so it reaches them at http://localhost:50123 instead.
// Optional publicKey, userData, and nonce values can be included in the request.
// Each input must not exceed [attestdoc.MAX_USER_DATA_SIZE_BYTES] (1024 bytes).
// On success, the function returns an io.ReadCloser containing the raw report bytes.
func GetAttestationReport(publicKey, userData, nonce []byte) (io.ReadCloser, error) {
	url := baseURL + "/api/v1/attestation/report"

	var params []string

	if len(publicKey) > 0 {
		params = append(params, "publicKey="+base64.URLEncoding.EncodeToString(publicKey))
	}

	if len(userData) > 0 {
		params = append(params, "userData="+base64.URLEncoding.EncodeToString(userData))
	}

	if len(nonce) > 0 {
		params = append(params, "nonce="+base64.URLEncoding.EncodeToString(nonce))
	}

	if len(params) > 0 {
		url += "?" + strings.Join(params, "&")
	}

	resp, err := client.Get(url)
	if err != nil {
		return nil, failedToGetAttestationReport(err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		// Success - return the response body
		return resp.Body, nil
	default:
		// Error - read the response body and return an error
		defer resp.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return nil, failedToGetAttestationReport(fmt.Errorf("%s and error to parse response: %w", resp.Status, err))
		}
		if err, ok := body["error"]; !ok {
			return nil, failedToGetAttestationReport(fmt.Errorf("%s and no error field in response", resp.Status))
		} else {
			return nil, failedToGetAttestationReport(fmt.Errorf("%s: %s", resp.Status, err))
		}
	}
}

func failedToGetAttestationReport(err error) error {
	return fmt.Errorf("failed to get attestation report: %w", err)
}
