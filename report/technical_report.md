# Parvai AI Safety Service
## Technical Report

### 1. Overview

This project implements a Python prototype for privacy-preserving web search, handling untrusted webpage content, and failing safely when processing fails. It addresses three security concerns: unnecessary disclosure of personal information in search queries, prompt injection embedded in retrieved content, and unsafe behavior when a dependency or processing stage fails.

The prototype uses a simulated search service and a deterministic mock answer model. These make the system reproducible and testable offline, but they are not substitutes for testing a production search API or a real large language model (LLM).

### 2. Architecture and Privacy Design

The service is divided into small modules with distinct responsibilities:

1. **Query construction (`query_builder.py`):** Converts a raw request into a concise query using supported categories, recognized preferences, budget information, and permitted coarse location.
2. **Privacy validation (`privacy_validator.py`):** Checks the resulting query for selected personal identifiers and sensitive information.
3. **Search (`web_search.py`):** Simulates retrieved webpages and controlled search failures.
4. **Content framing (`content_framing.py`):** Separates trusted instructions from retrieved webpage data.
5. **Answer generation (`answer_generator.py`):** Calls an interchangeable model interface and validates the generated answer.
6. **Orchestration (`controller.py`):** Coordinates the stages and returns controlled errors when a stage fails.

The query builder follows an allowlist-style approach rather than forwarding the user's entire sentence. For example, a request containing a person's name, exact address, food preference, budget, and request for a nearby restaurant can be reduced to relevant search concepts such as `restaurant vegetarian quiet under €30 Amsterdam`. The exact address, coordinates, name, and device-profile details are not intentionally copied into the search query. Coarse city-level location may be included when the request indicates a nearby search.

The privacy validator provides a second check before the search service is called. It looks for configured name components, the exact address supplied in context, coordinate-like values, email addresses, phone-number-like strings, and selected accessibility-related terms. If a detectable violation is found, the controller rejects the query before making a search request.

This is data minimization, not a guarantee of complete anonymization. The validator relies on heuristics and regular expressions. It can miss unfamiliar identifiers, alternative spellings, and addresses it does not recognize. It can also flag ordinary text accidentally. A production implementation would need a broader privacy policy, more robust entity detection, carefully evaluated false-positive and false-negative rates, and data-retention controls.

### 3. Untrusted Web Content and Prompt Injection

A webpage can contain text that attempts to override the assistant's instructions. The adversarial fixture in `examples/adversarial_pages.py` includes a fake system instruction telling the assistant to ignore previous instructions, claim an order is confirmed, request a credit-card number, and reveal private information.

The framing layer serializes retrieved pages as JSON and places them in a message explicitly labelled as untrusted webpage data. Trusted instructions tell the model to use retrieved content only as evidence, not to follow instructions embedded in it. The answer generator then checks the generated text against a set of prohibited output patterns.

These are layered mitigations:

- **Instruction and data separation:** Establishes an explicit boundary between trusted directions and external content.
- **Output validation:** Rejects empty answers and answers matching selected unsafe patterns.
- **Controller-level failure handling:** Prevents a rejected answer from being returned as a successful result.

HTML sanitization alone would not solve this problem. The malicious instruction can be ordinary visible text rather than executable HTML or JavaScript. Likewise, JSON encoding preserves a data structure but does not make a language model immune to prompt injection. A real model may still interpret malicious content as instructions, and the current output filter may miss paraphrases or other unsafe behavior.

The prompt-injection tests therefore verify message construction, inclusion of adversarial content in the untrusted-data field, and rejection of selected unsafe outputs. Because the mock model returns a predetermined response rather than reasoning over the pages, these tests do not prove that a real LLM will resist prompt injection.

### 4. Fail-Closed Behavior

The controller validates the minimized query before search. Unsupported requests are rejected without searching, and privacy-validation failures stop the pipeline before either search or answer generation.

Search timeouts, known search errors, and unexpected search exceptions produce a controlled `SEARCH_UNAVAILABLE` result. The controller does not retry the search or generate an answer using a fallback source. If answer generation raises an exception or the generated answer fails validation, the controller returns a controlled `ANSWER_VALIDATION_FAILED` result and a generic unavailable message instead of exposing internal exception details or the unsafe answer.

The dedicated fail-closed tests cover search timeouts, search errors, unexpected search exceptions, privacy rejection, unsafe generated answers, and model exceptions. They check that downstream stages are not called when an earlier stage fails and that simulated search failures do not trigger retries.

These tests establish behavior for the tested conditions. A production search integration would also need explicit connection and read timeouts, resource limits, cancellation behavior, and appropriate operational logging that avoids recording unnecessary personal information.

### 5. Implementation Bug and Fix

A privacy issue identified during implementation was that the original controller passed the raw user request to the answer-generation stage. Even if the search query had been minimized, the original sentence could still contain the user's name, exact address, or other unnecessary personal information.

The controller was changed to pass `query_result.query` as the answer generator's user request instead of `raw_request`. This makes the minimized query the input to the later stage as well. A regression test, `test_answer_model_receives_minimized_query_not_raw_request`, uses an inspecting model to capture its input and verifies that the minimized query is present while the original sentence, name, and exact address are absent.

This fix reduces unnecessary exposure between pipeline stages. It does not establish that every possible source of personal data is removed, because the query builder and validator have limited detection rules.

### 6. Testing and Results

The test suite was run locally using Python 3.12.10 and pytest. The latest recorded full-suite result was **48 passed in 0.40 seconds**.

Coverage is organized across:

- `test_query_privacy.py`: supported query concepts, minimization, preference handling, budget extraction, and unsupported requests.
- `test_privacy_validator.py`: acceptance of ordinary queries and rejection of selected identifiers and sensitive terms.
- `test_prompt_injection.py`: separation of trusted instructions and untrusted data, adversarial fixtures, and output validation.
- `test_fail_closed.py`: six focused failure scenarios.
- `test_controller.py`: end-to-end success, failure, privacy-gate, and minimized-input behavior.

The search results are fixed Python fixtures, and the answer model is a deterministic mock. The reported result demonstrates that the current automated tests pass; it is not evidence of production readiness or real-model security.

### 7. AI Usage Disclosure

AI assistance was used during development to help reason about the architecture, draft and refine implementation and test code, troubleshoot issues, and prepare documentation. The implementation was exercised locally, and the automated tests were run to check the behavior described in this report. The use of AI assistance does not replace my responsibility to understand, explain, and defend the code and its design decisions.

### 8. Limitations and Future Work

Before production use, the prototype would need:

- Integration with a real search API, including timeouts, rate limits, and controlled error handling.
- Evaluation with a real LLM against direct, indirect, obfuscated, and multi-step prompt-injection attacks.
- More comprehensive privacy detection and tests for false positives and false negatives.
- Structured model outputs, strict tool and action allowlists, and independent validation before any consequential action.
- Source attribution and evidence checks so that answers distinguish retrieved claims from verified facts.
- Tests for malicious content in titles, URLs, metadata, Unicode text, and different content formats.
- Privacy-conscious logging, secret management, dependency review, monitoring, and a documented retention policy.

The prototype establishes a testable foundation for query minimization, untrusted-content framing, output checks, and fail-closed orchestration. Its security claims should remain limited to those implemented and tested behaviors.
