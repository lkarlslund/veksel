package service

import (
	"errors"
	"strings"
	"testing"

	"github.com/lkarlslund/veksel/pkg/model"
)

func TestSubmitRawRefusesMessagesOverTheSizeLimit(t *testing.T) {
	mail, _, _ := testMailService(t)
	SetMaxMessageSize(1024)
	t.Cleanup(func() { SetMaxMessageSize(0) })
	raw := []byte("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: big\r\n\r\n" + strings.Repeat("x", 2048))
	_, err := mail.SubmitRaw(t.Context(), model.PrincipalRef{Kind: model.PrincipalUser, ID: "alice"}, raw)
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("err = %v, want ErrMessageTooLarge", err)
	}
	_, err = mail.Submit(t.Context(), model.PrincipalRef{Kind: model.PrincipalUser, ID: "alice"}, Submission{From: "alice@example.test", To: []string{"bob@example.test"}, Subject: "big", Body: strings.Repeat("y", 2048)})
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("structured submission err = %v, want ErrMessageTooLarge", err)
	}
	if err := CheckMessageSize(1000); err != nil {
		t.Fatal(err)
	}
}
