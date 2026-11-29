package checks

import (
	"errors"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/tmpl"
)

// chatTemplateReview finds what a person must read: prose that no benign
// template holds under a condition on message data, and a template that
// does not parse. On the research corpus it flags 0.8% of the tuning
// templates and 0.9% of the held-out templates.
var chatTemplateReview = check.Check{
	Info: check.Info{
		ID:    "chat-template-review",
		Title: "Chat template that adds unknown text on a condition",
		Description: "The chat template adds prose that vet does not find in the benign templates of its corpus, " +
			"and only when a condition on the messages or on the clock holds. " +
			"A logic bomb in a template uses such a condition, as a date, the first word of a message or a test of one character at a time. " +
			"vet also gives this finding for a template that it cannot parse, because it cannot show that the template is safe.",
		Remediation: "Read the text and the condition in the chat template. Compare the template with the template of the base model.",
		Technique:   TechniquePoisonedChatTemplate,
		Grade:       check.Unknown,
	},
	Kinds:   []artifact.Kind{artifact.ChatTemplate},
	Version: 1,
	Run: func(in *check.Input) ([]check.Signal, error) {
		r, err := templateOf(in)
		var se *tmpl.SyntaxError
		if errors.As(err, &se) {
			return []check.Signal{{
				At:    check.At{Offset: int64(se.Offset), HasOffset: true, Key: "syntax"},
				Title: "vet cannot parse the chat template: " + se.Reason,
				Grade: check.Unknown, Proof: check.Structural,
			}}, nil
		}
		if err != nil {
			return nil, err
		}
		out := r.review()
		if !r.f.Complete {
			return out, errIncomplete
		}
		return out, nil
	},
}
