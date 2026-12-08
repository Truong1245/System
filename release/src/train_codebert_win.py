#!/usr/bin/env python3
"""
V26-MIL — mô hình: CodeBERT (<s> mỗi cửa sổ) -> BiGRU -> Gated Attention MIL -> Linear(H, 6).
Một luồng cho cả case 1 (N = 1: α = 1, H = h'_1) và case 2 (N ≥ 2). Không có nhánh theo case.

  x_i      = CodeBERT(cửa sổ i)[<s>]                      ∈ ℝ^768
  h'_i     = [GRU_f(x)_i ; GRU_b(x)_i]                    ∈ ℝ^768   (384 mỗi chiều)
  a_i      = wᵀ (tanh(V h'_i) ⊙ σ(U h'_i))               V, U ∈ ℝ^{128×768}, w ∈ ℝ^128   (Ilse et al., 2018)
  α        = softmax(a)  (chỉ trên N cửa sổ thật)
  H        = Σ α_i h'_i ;  z = W_o · dropout(H) + b       ∈ ℝ^6 (logit) ; p = σ(z)
"""
import json
import os

import torch
import torch.nn as nn
import torch.nn.functional as F

HEAD_FILE = "mil_head.pt"
HEAD_CFG = "mil_head.json"


class MILHead(nn.Module):
    def __init__(self, hidden=768, attn_dim=128, n_labels=6, dropout=0.1):
        super().__init__()
        if hidden % 2:
            raise ValueError("hidden phải chẵn (BiGRU chia đôi)")
        self.cfg = {"hidden": hidden, "attn_dim": attn_dim, "n_labels": n_labels, "dropout": dropout}
        self.gru = nn.GRU(hidden, hidden // 2, num_layers=1, batch_first=True, bidirectional=True)
        self.V = nn.Linear(hidden, attn_dim)
        self.U = nn.Linear(hidden, attn_dim)
        self.w = nn.Linear(attn_dim, 1, bias=False)
        self.drop = nn.Dropout(dropout)
        self.out = nn.Linear(hidden, n_labels)

    def forward(self, X, lengths):
        """X: [B, Nmax, hidden] (đệm 0 sau N_b), lengths: list/tensor N_b ≥ 1.
        -> logits [B, n_labels], alpha [B, Nmax] (0 ở vị trí đệm)."""
        X = X.float()
        lens = torch.as_tensor(lengths, dtype=torch.long, device=X.device)
        with torch.autocast(device_type=X.device.type, enabled=False):
            packed = nn.utils.rnn.pack_padded_sequence(X, lens.cpu(), batch_first=True, enforce_sorted=False)
            hp, _ = self.gru(packed)
            h, _ = nn.utils.rnn.pad_packed_sequence(hp, batch_first=True, total_length=X.shape[1])   # [B, Nmax, hidden]
            a = self.w(torch.tanh(self.V(h)) * torch.sigmoid(self.U(h))).squeeze(-1)                  # [B, Nmax]
            mask = torch.arange(X.shape[1], device=X.device)[None, :] < lens[:, None]
            a = a.masked_fill(~mask, float("-inf"))
            alpha = torch.softmax(a, dim=1)
            Hb = torch.bmm(alpha.unsqueeze(1), h).squeeze(1)                                          # [B, hidden]
            logits = self.out(self.drop(Hb))
        return logits, alpha

    def save(self, d):
        torch.save(self.state_dict(), os.path.join(d, HEAD_FILE))
        json.dump(self.cfg, open(os.path.join(d, HEAD_CFG), "w"), indent=1)

    @classmethod
    def load(cls, d, map_location="cpu"):
        m = cls(**json.load(open(os.path.join(d, HEAD_CFG))))
        m.load_state_dict(torch.load(os.path.join(d, HEAD_FILE), map_location=map_location))
        return m


class MILNet(nn.Module):
    """encoder = transformers AutoModel (RobertaModel). encode(): vector <s> từng cửa sổ."""
    def __init__(self, encoder, attn_dim=128, n_labels=6, dropout=0.1, head=None):
        super().__init__()
        self.enc = encoder
        H = encoder.config.hidden_size
        self.head = head if head is not None else MILHead(H, attn_dim, n_labels, dropout)

    def encode(self, ids, am, output_attentions=False):
        o = self.enc(input_ids=ids, attention_mask=am, output_attentions=output_attentions)
        cls = o.last_hidden_state[:, 0]
        return (cls, o.attentions) if output_attentions else cls

    def aggregate(self, vecs):
        """vecs: list (mỗi hàm) tensor [N_f, H] -> logits [B, 6], list α_f [N_f]."""
        lens = [int(v.shape[0]) for v in vecs]
        X = nn.utils.rnn.pad_sequence([v.float() for v in vecs], batch_first=True)
        logits, alpha = self.head(X, lens)
        return logits, [alpha[b, :n] for b, n in enumerate(lens)]

    def save(self, d, tok=None):
        os.makedirs(d, exist_ok=True)
        self.enc.save_pretrained(d)
        self.head.save(d)
        if tok is not None:
            tok.save_pretrained(d)

    @classmethod
    def load(cls, d, map_location="cpu"):
        from transformers import AutoModel
        enc = AutoModel.from_pretrained(d, add_pooling_layer=False)
        return cls(enc, head=MILHead.load(d, map_location))


def pad_batch(wins, pad_id):
    """Danh sách cửa sổ (list token, độ dài ≤ 512) -> ids, mask [B, Lmax] (đệm động; tương đương đệm 512 nhờ mask)."""
    L = max(len(w) for w in wins)
    ids = torch.full((len(wins), L), pad_id, dtype=torch.long)
    am = torch.zeros((len(wins), L), dtype=torch.long)
    for k, w in enumerate(wins):
        ids[k, :len(w)] = torch.as_tensor(list(w), dtype=torch.long)
        am[k, :len(w)] = 1
    return ids, am


def encode_windows(net, wins, pad_id, device, amp, chunk, grad=False):
    """Mã hóa danh sách cửa sổ theo lô nhỏ (gom độ dài gần nhau), giữ thứ tự -> [len(wins), H]."""
    if not wins:
        return torch.zeros((0, net.enc.config.hidden_size), device=device)
    order = sorted(range(len(wins)), key=lambda i: len(wins[i]))
    res = [None] * len(wins)
    ctx = torch.enable_grad() if grad else torch.no_grad()
    with ctx:
        for s in range(0, len(order), chunk):
            idx = order[s:s + chunk]
            ids, am = pad_batch([wins[i] for i in idx], pad_id)
            with torch.autocast(device_type=device.type, dtype=torch.float16, enabled=amp):
                v = net.encode(ids.to(device), am.to(device))
            for j, i in enumerate(idx):
                res[i] = v[j].float()
    return torch.stack(res)
