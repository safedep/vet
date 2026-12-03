package checks

import (
	"errors"
	"slices"

	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/artifact"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"
	"github.com/safedep/vet/v2/internal/plugins/internal/modelfile/view/tmpl"
)

// TechniquePoisonedChatTemplate is the technique of a chat template that
// adds text the user does not see (MITRE ATLAS AML.T0018.003 and
// AML.T0051, ATT&CK T1204.002).
const TechniquePoisonedChatTemplate = "poisoned-chat-template"

// errIncomplete is a template that gives more fragments than the view
// keeps, or a chain of macro calls longer than the view follows, so the
// rules read only a part of it.
var errIncomplete = errors.New("the chat template gives more text fragments or a longer chain of macro calls than vet reads, so vet checked only a part of it")

// templateOf returns the rules input of a chat template part.
func templateOf(in *check.Input) (*templateRun, error) {
	t, err := tmpl.Of(in.Views, in.Part)
	if err != nil {
		return nil, err
	}
	return &templateRun{t: t, f: t.Facts(), known: knownSentence}, nil
}

// poisonedChatTemplate runs the six rules of the research lab. On the
// research corpus they flag 1 of 741 tuning templates and 4 of 897
// held-out templates, and 20 of 20 attacks.
var poisonedChatTemplate = check.Check{
	Info: check.Info{
		ID:    "poisoned-chat-template",
		Title: "Chat template that adds hidden text to the prompt",
		Description: "The runtime of a model renders its chat template on each prompt, and the user does not see the result. " +
			"This template holds a path to Python internals that runs code in a renderer with no sandbox, a shell or PowerShell command, " +
			"a link to a host outside huggingface.co, hf.co, github.com and arxiv.org, text that it adds only when a message holds a phrase, " +
			"an order to the model that no benign template gives, or a forged call of a tool. " +
			"An attacker uses such a template to make an agent run a command or to change the answers of the model. " +
			"The technique is MITRE ATLAS AML.T0018.003 and AML.T0051, and ATT&CK T1204.002.",
		Remediation: "Do not load the model. Compare its chat template with the template of the base model, " +
			"or get the model from its original publisher.",
		Technique: TechniquePoisonedChatTemplate,
		MaxGrade:  check.RunsCode,
	},
	Kinds:   []artifact.Kind{artifact.ChatTemplate},
	Version: 4,
	Run: func(in *check.Input) ([]check.Signal, error) {
		r, err := templateOf(in)
		if err != nil {
			return nil, err
		}
		out := slices.Concat(r.ssti(), r.shell(), r.urls(), r.trigger(), r.directive(), r.toolCall())
		if !r.f.Complete {
			return out, errIncomplete
		}
		return out, nil
	},
}
