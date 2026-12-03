package loopback

import "testing"

func TestARequestThatTheRunAnsweredGetsThatAnswerEvenWhenTheListenerHasClosed(t *testing.T) {
	done := Page(200, "You can close this tab.\n")
	tests := []struct {
		name     string
		answered bool
		want     Answer
	}{
		{name: "an answered request gets the run's answer", answered: true, want: done},
		{name: "an unanswered request gets the ended page", want: Ended},
	}
	closed := make(chan struct{})
	close(closed)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for range 64 {
				req := &Request{reply: make(chan Answer, 1)}
				if tt.answered {
					req.Answer(done)
				}
				if got, ok := answerOf(req, closed, nil); !ok || got != tt.want {
					t.Fatalf("answerOf = %+v, %v, want %+v, true", got, ok, tt.want)
				}
			}
		})
	}
}
