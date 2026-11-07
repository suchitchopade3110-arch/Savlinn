"""A tiny app with one risky pattern, for the quickstart (docs/quickstart.md).

Loading a model with ``trust_remote_code=True`` runs code that ships with the model repository.
"""

from transformers import AutoModelForCausalLM

model = AutoModelForCausalLM.from_pretrained("example-org/example-model", trust_remote_code=True)
