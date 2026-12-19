"""Optional fine-tuned model integration, kept separate from the deterministic rules.

Nothing here invents an endpoint, key, or checkpoint. The model is used only when
SENTINELPATCH_MODEL_PATH points to a Hugging Face model id or a local directory
(full model or LoRA adapter folder). Otherwise the app reports that it is using
the rule-based fallback. Model output is untrusted text: it is displayed, never executed.
"""
import os
from dataclasses import asdict, dataclass
from typing import Optional

PROMPT = (
    "You are a defensive secure-code assistant. The following {language} code has these suspected "
    "issues: {issues}.\nExplain the root cause briefly, then output a safer version of the code.\n\n"
    "Code:\n{code}\n"
)


@dataclass
class ModelResult:
    engine: str
    model_configured: bool
    used_model: bool
    suggestion: Optional[str]
    message: str

    def to_dict(self):
        return asdict(self)


class ModelService:
    def __init__(self):
        self.model_path = os.getenv("SENTINELPATCH_MODEL_PATH", "").strip()
        self.max_new_tokens = int(os.getenv("SENTINELPATCH_MAX_NEW_TOKENS", "512"))
        self.device = os.getenv("SENTINELPATCH_DEVICE", "").strip()
        self.trust_remote_code = os.getenv("SENTINELPATCH_TRUST_REMOTE_CODE", "false").lower() == "true"
        self._tok = self._model = None

    @property
    def configured(self):
        return bool(self.model_path)

    def _load(self):
        if self._model is not None:
            return
        from transformers import AutoTokenizer  # optional dependency, imported lazily

        self._tok = AutoTokenizer.from_pretrained(self.model_path, trust_remote_code=self.trust_remote_code)
        if os.path.exists(os.path.join(self.model_path, "adapter_config.json")):
            from peft import AutoPeftModelForCausalLM  # LoRA adapter folder
            self._model = AutoPeftModelForCausalLM.from_pretrained(self.model_path)
        else:
            from transformers import AutoModelForCausalLM
            self._model = AutoModelForCausalLM.from_pretrained(
                self.model_path, trust_remote_code=self.trust_remote_code)
        if self.device:
            self._model.to(self.device)

    def _generate(self, prompt):
        self._load()
        if getattr(self._tok, "chat_template", None):
            text = self._tok.apply_chat_template([{"role": "user", "content": prompt}],
                                                 tokenize=False, add_generation_prompt=True)
        else:
            text = prompt
        inputs = self._tok(text, return_tensors="pt").to(self._model.device)
        out = self._model.generate(**inputs, max_new_tokens=self.max_new_tokens, do_sample=False)
        return self._tok.decode(out[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True).strip()

    def suggest_patch(self, code, language, findings):
        if not self.configured:
            return ModelResult("rule-based-fallback", False, False, None,
                               "No model configured (SENTINELPATCH_MODEL_PATH is unset). "
                               "Using deterministic rule-based analysis only.")
        issues = ", ".join(sorted({f["cwe_id"] for f in findings})) or "none detected by rules"
        try:
            text = self._generate(PROMPT.format(language=language, issues=issues, code=code))
        except Exception as exc:  # missing deps, bad path, out of memory, etc.
            return ModelResult("rule-based-fallback", True, False, None,
                               f"Model could not be used ({type(exc).__name__}). Using rule-based fallback.")
        return ModelResult("model", True, True, text,
                           "Model-generated suggestion. Unverified: review before use.")


_service = None


def get_model_service():
    global _service
    if _service is None:
        _service = ModelService()
    return _service
