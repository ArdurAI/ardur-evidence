package spiffe

import (
	"context"
	"crypto/x509"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

func TestNewSPIREClientRejectsMissingOwner(t *testing.T) {
	_, err := NewSPIREClient(context.Background(), SPIREClientOptions{})
	if err == nil {
		t.Fatal("NewSPIREClient() should reject a missing owner ID before dialing SPIRE")
	}
	if !strings.Contains(err.Error(), "owner_id is required") {
		t.Fatalf("NewSPIREClient() error = %q", err.Error())
	}
}

func TestNewSPIREClientRejectsInvalidOwner(t *testing.T) {
	_, err := NewSPIREClient(
		context.Background(),
		SPIREClientOptions{OwnerID: "https://example.org/not-spiffe"},
	)
	if err == nil {
		t.Fatal("NewSPIREClient() should reject an invalid owner ID before dialing SPIRE")
	}
	if !strings.Contains(err.Error(), "invalid owner_id") {
		t.Fatalf("NewSPIREClient() error = %q", err.Error())
	}
}

type blockingSVIDSource struct {
	waiting chan struct{}
	closed  chan struct{} // nil models a source that does not wake waiters on close.
}

func (s *blockingSVIDSource) WaitUntilUpdated(ctx context.Context) error {
	close(s.waiting)
	select {
	case <-s.closed:
		return errors.New("source closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *blockingSVIDSource) Close() error {
	if s.closed != nil {
		close(s.closed)
	}
	return nil
}

func (*blockingSVIDSource) GetX509SVID() (*x509svid.SVID, error) {
	panic("unexpected SVID fetch after a failed wait")
}

func TestSPIREClientWatchRotation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		closeClient bool
		wakeOnClose bool
		want        error
	}{
		{name: "close_then_cancel", closeClient: true, want: ErrClosed},
		{name: "close_wakes_waiter", closeClient: true, wakeOnClose: true, want: ErrClosed},
		{name: "cancel_without_close", want: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source := &blockingSVIDSource{waiting: make(chan struct{})}
				if tc.wakeOnClose {
					source.closed = make(chan struct{})
				}
				client := &SPIREClient{source: source}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := make(chan error, 1)
				go func() { result <- client.WatchRotation(ctx, nil) }()
				<-source.waiting
				synctest.Wait()

				if tc.closeClient {
					if err := client.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if !tc.wakeOnClose {
					cancel()
				}
				if err := <-result; err != tc.want {
					t.Fatalf("WatchRotation() = %v, want %v", err, tc.want)
				}
			})
		})
	}
}

func TestSPIREClientWatchRotationAlreadyClosed(t *testing.T) {
	source := &blockingSVIDSource{waiting: make(chan struct{}), closed: make(chan struct{})}
	client := &SPIREClient{source: source}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.WatchRotation(t.Context(), nil); err != ErrClosed {
		t.Fatalf("WatchRotation() = %v, want ErrClosed", err)
	}
	select {
	case <-source.waiting:
		t.Fatal("WatchRotation waited on a closed client")
	default:
	}
}

func TestSPIREClientSVIDToIdentityRejectsEmptyCertificateChain(t *testing.T) {
	id := spiffeid.RequireFromString("spiffe://example.org/ns/default/sa/agent")
	client := &SPIREClient{ownerID: "spiffe://example.org/owner/alice"}

	_, err := client.svidToIdentity(&x509svid.SVID{ID: id})
	if err == nil {
		t.Fatal("svidToIdentity() should reject an empty certificate chain")
	}
	if !strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("svidToIdentity() error = %q", err.Error())
	}
}

func TestSPIREClientSVIDToIdentityMapsCertificateMetadata(t *testing.T) {
	id := spiffeid.RequireFromString("spiffe://example.org/ns/default/sa/agent")
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	client := &SPIREClient{
		ownerID:    "spiffe://example.org/owner/alice",
		a2aCardRef: "https://agents.example.org/cards/agent.json",
	}

	identity, err := client.svidToIdentity(&x509svid.SVID{
		ID:           id,
		Certificates: []*x509.Certificate{{NotAfter: expires}},
	})
	if err != nil {
		t.Fatalf("svidToIdentity() error = %v", err)
	}
	if identity.SPIFFEID != id.String() {
		t.Fatalf("SPIFFEID = %q, want %q", identity.SPIFFEID, id.String())
	}
	if identity.OwnerID != client.ownerID {
		t.Fatalf("OwnerID = %q, want %q", identity.OwnerID, client.ownerID)
	}
	if got := reflect.TypeOf(identity.OwnerID).Name(); got != "UnverifiedOwnerID" {
		t.Fatalf("OwnerID type = %q, want UnverifiedOwnerID", got)
	}
	if identity.TrustDomain != "example.org" {
		t.Fatalf("TrustDomain = %q, want example.org", identity.TrustDomain)
	}
	if !identity.ExpiresAt.Equal(expires) {
		t.Fatalf("ExpiresAt = %s, want %s", identity.ExpiresAt, expires)
	}
	if identity.A2ACardRef != client.a2aCardRef {
		t.Fatalf("A2ACardRef = %q, want %q", identity.A2ACardRef, client.a2aCardRef)
	}
}
