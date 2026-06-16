# AI Engine

Groq API (Llama 3.3 70B) integration. Three roles:

1. `incident_summarizer.py` — natural-language summary + root cause + recommended action for a given incident
2. `compliance_writer.py` — turns legal_layer structured output (GDPR/NIS2 obligations) into ready-to-use notification text
3. `chat_handler.py` — interactive chatbot answering questions about current incidents/compliance status

`client.py` holds the shared Groq client (API key from `.env`, model config, retry logic).

The AI engine never decides legal obligations itself — that logic lives in `legal_layer/` (deterministic).
The AI engine only summarizes, explains, and writes — keeping the legal logic auditable.
