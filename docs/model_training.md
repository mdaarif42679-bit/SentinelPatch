# Model training

## Configuration (set in Adaption AutoScientist)
- Method: SFT
- Base model: `Qwen/Qwen3.5-2B`
- LoRA rank: 16
- Epochs: 2

**Status:** the job was running when this documentation was written. No result, checkpoint, or metric exists in this repository. Do not report accuracy until you have evaluated the exported model yourself on held-out data.

## Connecting the trained model after export
1. Export the model or adapter from Adaption and download it, or publish it to a Hugging Face repo you control.
2. Install optional dependencies: `pip install transformers torch peft`.
3. Set in `.env`:
   ```
   SENTINELPATCH_MODEL_PATH=/path/to/exported/model   # or a Hugging Face id
   SENTINELPATCH_DEVICE=cuda                          # optional
   ```
   A folder containing `adapter_config.json` is loaded as a LoRA adapter through `peft` (its base model must be reachable). Otherwise it is loaded as a full causal LM.
4. Restart the app. `GET /api/health` reports `model_configured: true`, and the UI shows model suggestions in a separate, "unverified" panel. If loading fails, the app falls back to rules and says so.
5. Adjust `PROMPT` in `src/model_service.py` to match the prompt format used in training.
