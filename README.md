# Parvai AI Safety Service

A Python prototype for privacy-preserving web search, untrusted webpage handling, and fail-closed behavior.

## Architecture

- `app/query_builder.py`: Extracts supported search concepts.
- `app/privacy_validator.py`: Detects selected personal-data patterns.
- `app/web_search.py`: Simulates search results, failures, and timeouts.
- `app/content_framing.py`: Separates trusted instructions from untrusted webpage data.
- `app/answer_generator.py`: Generates and validates answers using a model interface.
- `app/controller.py`: Coordinates the pipeline and fails closed.

## Setup

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Run tests:

```powershell
python -m pytest -v
```

## Security limitations

This is a prototype, not a production-ready security boundary. The privacy detector uses pattern matching and cannot detect every identifier. JSON framing and trusted instructions do not guarantee resistance to real-model prompt injection. The mock model does not prove real-model resistance. Output filters may miss paraphrased unsafe responses. Search results are simulated.

## Status

The offline prototype and automated tests are implemented. Real search integration, real-LLM security evaluation, and production readiness remain future work.
