# ADR 0003: Isolation Forest plus a statistical envelope

**Status:** accepted

**Context.** Rules miss behaviour nobody wrote a rule for. Labelled attack data is not available, so the model has to learn from normal traffic only.

**Decision.** Score each source IP per closed 5-minute bucket on nine behavioural features with an Isolation Forest, and flag any unbounded feature far above the training distribution (an envelope), because the forest alone cannot tell "much more than ever seen" from "a bit more". Explanations name the features that drove the score; alerts carry a sample of the events.

**Consequences.** Cheap to train and explain. The reported precision and recall come from simulated traffic; `sentinel train --from-db` refits on real stored traffic.
