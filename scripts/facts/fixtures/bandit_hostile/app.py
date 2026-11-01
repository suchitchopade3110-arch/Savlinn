import pickle

import torch
from transformers import AutoModel


def load(blob, path):
    pickle.loads(blob)
    pickle.loads(blob)  # nosec
    torch.load(path)
    return AutoModel.from_pretrained("org/model")
