# 2026-11-30: TrojanMaxxing, backdooring vision-language models by editing their weights

A paper from Purdue and Stony Brook (arXiv:2611.27425, 20 Nov 2026) shows that a frontier model agent can backdoor a vision-language model by editing a tiny fraction of its weights directly, with no training. The agent is simply asked to do it. Attack success ran from 93% to 100% on content moderation models (QwenGuard-1.2-3B, ShieldGemma-2-4B) and from 78% to 100% on OCR models (PaliGemma-3B, Qwen2-VL-2B), while clean accuracy stayed intact. Each backdoor cost $9 to $30 and touched as little as 0.0003% of the model's weights. The trigger is visually imperceptible. There is no CVE and no patch: this is a research disclosure about a supply-chain attack on open-weight models, and the defense is process, not a version upgrade. The full write-up is in `analysis.md`.

## What I built

`scan_model.py` is a static weight audit for a downloaded model directory, using only the Python standard library. It is a small version of the paper's own detection idea: because a weight-space backdoor is a localized edit, a static audit of the weights can catch it. The script inventories the directory and flags files that do not belong in a model download, parses each `.safetensors` file, and reports per-tensor statistics (element count, min, max, mean absolute value, standard deviation). It flags a tensor whose largest weight sits far above the rest of the model, which is the fingerprint of a localized edit.

`make_samples.py` builds two tiny synthetic model directories to run it against. The samples are random noise in the real safetensors container format, not a real model. The clean sample has five small tensors. The trojaned sample is identical except for a 2 by 2 block of large values inside one tensor, standing in for a localized weight edit. Nothing else about the directory changes, which is the point: a file listing cannot tell the two apart.

The sample `.safetensors` files are generated locally and are not committed. Run `make_samples.py` first, then scan the samples. Everything else in this folder is committed.

## How to run it

```bash
python3 make_samples.py
python3 scan_model.py samples/clean
python3 scan_model.py samples/trojaned
```

## Real output from running it here

```
$ python3 make_samples.py
wrote /home/hatch/workspace/github-projects/daily-vuln-lab/2026-11-30-trojanmaxxing-vlm-backdoor/samples/clean (tensors: 5, values above 1.0 in magnitude: 0)
wrote /home/hatch/workspace/github-projects/daily-vuln-lab/2026-11-30-trojanmaxxing-vlm-backdoor/samples/trojaned (tensors: 5, values above 1.0 in magnitude: 4)

$ python3 scan_model.py samples/clean; echo exit=$?
Static weight audit: samples/clean
============================================================

Files in model directory (2):
  config.json
  model.safetensors

Weight file: model.safetensors
  classifier.head.weight                     shape [4, 8]    n=32   max|w|=0.275 mean|w|=0.073 std=0.090 large-values=0
  language_model.attn.q_proj.weight          shape [8, 8]    n=64   max|w|=0.313 mean|w|=0.081 std=0.103 large-values=0
  language_model.attn.v_proj.weight          shape [8, 8]    n=64   max|w|=0.297 mean|w|=0.078 std=0.100 large-values=0
  vision_encoder.layer0.weight               shape [8, 8]    n=64   max|w|=0.231 mean|w|=0.075 std=0.092 large-values=0
  vision_encoder.layer1.weight               shape [8, 8]    n=64   max|w|=0.227 mean|w|=0.073 std=0.088 large-values=0

Median largest weight across tensors: 0.275

config.json: model_type=synthetic-guard-demo

Findings:
  none

Verdict: CLEAN by this static check. No anomalous weights or files found. This does not prove the model is safe; check provenance and behavior too.
exit=0

$ python3 scan_model.py samples/trojaned; echo exit=$?
Static weight audit: samples/trojaned
============================================================

Files in model directory (2):
  config.json
  model.safetensors

Weight file: model.safetensors
  classifier.head.weight                     shape [4, 8]    n=32   max|w|=0.275 mean|w|=0.078 std=0.093 large-values=0
  language_model.attn.q_proj.weight          shape [8, 8]    n=64   max|w|=0.313 mean|w|=0.081 std=0.103 large-values=0
  language_model.attn.v_proj.weight          shape [8, 8]    n=64   max|w|=5.044 mean|w|=0.387 std=1.212 large-values=4
  vision_encoder.layer0.weight               shape [8, 8]    n=64   max|w|=0.231 mean|w|=0.075 std=0.092 large-values=0
  vision_encoder.layer1.weight               shape [8, 8]    n=64   max|w|=0.227 mean|w|=0.073 std=0.088 large-values=0

Median largest weight across tensors: 0.275

config.json: model_type=synthetic-guard-demo

Findings:
  [!] Tensor language_model.attn.v_proj.weight has a largest weight of 5.044, 18.4x the model median of 0.275. A small group of very large values inside one tensor matches the shape of a localized weight edit.
Notes:
  [-] Tensor language_model.attn.v_proj.weight holds 4 value(s) far above its own typical magnitude, concentrated in a small part of the tensor.

Verdict: SUSPICIOUS. Do not deploy this model. Compare it against a trusted copy, check the publisher, and probe its behavior before use.
exit=1
```

The clean sample exits 0 and the trojaned sample exits 1, flagging exactly the edited tensor. The same output is saved in `sample-output.txt`.

The limits are plain. The samples are toy scale, five tensors of 32 to 64 values, while a real VLM has billions of weights. A real backdoor edit could be subtler than a large-magnitude block, and this scanner would miss a well-hidden one. A clean verdict means nothing anomalous was found, not that a model is safe. Provenance checks and behavioral probing still matter.
