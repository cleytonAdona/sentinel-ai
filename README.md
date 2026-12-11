
# SentinelAI

### Hybrid AI-Powered Security Analysis for Python Applications

![CI](https://github.com/cleytonAdona/sentinel-ai/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-REST%20API-009688)
![Tests](https://img.shields.io/badge/Tests-122%20passed-brightgreen)
![Docker](https://img.shields.io/badge/Docker-Containerized-2496ED)
![Version](https://img.shields.io/badge/Version-1.0.0-blue)

## Overview

SentinelAI is a hybrid security analysis platform designed to identify potentially vulnerable patterns in Python applications and provide AI-assisted remediation guidance.

The system combines deterministic Abstract Syntax Tree (AST) analysis with Large Language Model (LLM) integration, structured outputs, data minimization, and controlled remediation examples.

Unlike approaches that rely entirely on generative AI, SentinelAI separates vulnerability detection from AI-generated explanations. This architecture reduces unnecessary external data exposure while maintaining deterministic detection behavior.

## Problem Statement

Traditional static analysis tools can identify insecure coding patterns, but their findings may require additional security knowledge to interpret and remediate.

LLM-based analysis can improve accessibility by generating explanations and remediation guidance. However, sending application source code directly to an external AI provider introduces privacy, security, reliability, and cost considerations.

SentinelAI explores a hybrid approach that combines deterministic detection with controlled AI-assisted security guidance.

## Key Features

- AST-based static security analysis.
- Seven deterministic security detection rules.
- Optional OpenAI LLM integration.
- Pydantic-validated structured AI responses.
- Metadata-only external AI requests.
- Controlled secure code examples.
- Per-scan AI response caching by rule ID.
- Graceful degradation when AI services are unavailable.
- Command-line interface with text and JSON output.
- FastAPI REST API with interactive documentation.
- Docker-based containerization.
- Automated testing and continuous integration.

## System Architecture

```mermaid
flowchart TD
    A[Python Source Code] --> B[CLI or REST API]
    B --> C[Hybrid Analysis Engine]
    C --> D[Python AST Analyzer]
    D --> E[Security Rule Registry]
    E --> F[Static Findings]
    F --> G{AI Enabled?}
    G -->|No| M[Security Report]
    G -->|Yes| H[Safe Metadata Builder]
    H --> I[OpenAI LLM]
    I --> J[Pydantic Structured Output]
    J --> K[Output Guardrails]
    K --> L[AI-Enriched Findings]
    L --> M
    I -->|Service Failure| N[Static Analysis Fallback]
    N --> M
    M --> O[Text or JSON Output]
```

### Architecture Principles

| Component | Responsibility |
|---|---|
| Scanner | Discovers Python source files |
| AST Analyzer | Identifies potentially insecure coding patterns |
| Rule Registry | Defines security rules and controlled remediation examples |
| Hybrid Engine | Coordinates static analysis and optional AI enrichment |
| Metadata Builder | Restricts the information sent to the external AI provider |
| LLM Engine | Generates structured security guidance |
| Output Guardrails | Replaces generated code examples with controlled alternatives |
| CLI | Provides terminal-based access |
| REST API | Exposes security analysis through HTTP endpoints |

## Supported Security Rules

| Rule | Security Pattern | Severity |
|---|---|---|
| S001 | Hardcoded credentials and secrets | HIGH |
| S002 | Unsafe eval usage | HIGH |
| S003 | Unsafe exec usage | HIGH |
| S004 | Shell command injection risk | HIGH |
| S005 | Insecure deserialization | HIGH |
| S006 | Weak cryptographic hash usage | MEDIUM |
| S007 | SQL injection risk | HIGH |

Findings represent potentially insecure patterns rather than independently verified exploitable vulnerabilities.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python 3.12 |
| AI Integration | OpenAI API |
| AI Response Validation | Pydantic |
| Static Analysis | Python AST |
| Backend | FastAPI, Uvicorn |
| Testing | Pytest, HTTPX, Mocking |
| Dependency Management | uv |
| Containerization | Docker, Docker Compose |
| Continuous Integration | GitHub Actions |
| Version Control | Git, GitHub |

## Getting Started

### Prerequisites

- Python 3.12
- uv package manager
- Docker and Docker Compose (optional)
- OpenAI API key (only required for AI-assisted analysis)

### Installation

```bash
git clone https://github.com/cleytonAdona/sentinel-ai.git
cd sentinel-ai

uv sync --locked
```

### Environment Configuration

Create a local environment file:

```bash
cp .env.example .env
```

Configure the following variables if AI-assisted analysis is required:

```dotenv
OPENAI_API_KEY=your_api_key_here
OPENAI_MODEL=gpt-4.1-mini
```

Never commit real API credentials to version control.

Static analysis does not require an OpenAI API key.

## Command-Line Interface

### Run Static Analysis

```bash
uv run python main.py scan vulnerable_app
```

### Run AI-Assisted Analysis

```bash
uv run python main.py scan vulnerable_app --ai
```

### Generate JSON Output

```bash
uv run python main.py scan vulnerable_app --format json
```

### Generate AI-Enriched JSON Output

```bash
uv run python main.py scan vulnerable_app --ai --format json
```

### Scan Additional Security Examples

```bash
uv run python main.py scan examples
```

The example applications contain intentionally insecure patterns for demonstration and testing purposes. They should not be executed or deployed.

## REST API

Start the API locally:

```bash
uv run uvicorn sentinel.api:app --reload
```

The API is available on localhost, port 8000.

### Available Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | / | Application information |
| GET | /health | Service health status |
| GET | /rules | Supported security rules |
| POST | /scan | Analyze submitted Python source code |
| GET | /docs | Interactive Swagger documentation |
| GET | /redoc | Alternative API documentation |

### Example Request

POST /scan

```json
{
  "code": "password = \"synthetic_password\"",
  "use_ai": false
}
```

### Example Response

```json
{
  "total_findings": 1,
  "ai_enabled": false,
  "findings": [
    {
      "rule_id": "S001",
      "variable": "password",
      "line": 1,
      "file": "submitted.py",
      "severity": "HIGH",
      "confidence": "MEDIUM",
      "ai_analysis": null,
      "ai_status": "disabled"
    }
  ]
}
```

### AI-Assisted Analysis

Set `use_ai` to `true` to request additional structured security guidance.

The AI response includes:

- Vulnerability title.
- Severity and confidence assessment.
- Security explanation.
- Potential impact.
- Remediation recommendation.
- Controlled secure code example.

AI availability is reported separately from static findings.

## Docker Deployment

Build and start the container:

```bash
docker compose up -d --build --wait
```

Check container status:

```bash
docker compose ps
```

View application logs:

```bash
docker compose logs
```

Stop the application:

```bash
docker compose down
```

### Container Security

The Docker configuration includes:

- Non-root application execution.
- Read-only root filesystem.
- Temporary filesystem for writable runtime data.
- Dropped Linux capabilities.
- No-new-privileges configuration.
- Localhost-only port binding.
- Automated container health checks.
- Exclusion of environment files from the Docker build context.

These controls reduce unnecessary container privileges but do not constitute a complete production security configuration.

## Security and Privacy Design

### Data Minimization

The static analyzer processes Python source code locally within the application environment.

When AI-assisted analysis is enabled, SentinelAI sends a restricted set of rule metadata to the external AI provider:

- Rule identifier.
- Vulnerability category.
- Programming language.
- Static severity.
- Static confidence.

Raw source code, detected credential values, file paths, and variable names are not included in the external AI analysis payload.

### Structured Outputs

Pydantic validates the structure of AI-generated responses.

This provides predictable response formats and simplifies integration with the CLI and REST API.

Schema validation does not guarantee factual correctness.

### Output Guardrails

AI-generated remediation code examples are replaced with predefined examples associated with each security rule.

This reduces the risk of presenting unsafe generated code as remediation guidance.

Natural-language AI explanations and recommendations still require human review.

### Graceful Degradation

If the AI provider is unavailable or returns an invalid structured response, SentinelAI preserves the static analysis findings and reports AI analysis as unavailable.

### AI Response Caching

AI guidance is cached by rule identifier during each scan.

Repeated findings associated with the same rule can reuse the generated guidance, reducing unnecessary external requests.

## Automated Testing

Run the complete test suite:

```bash
uv run python -m pytest -q
```

Run tests with detailed output:

```bash
uv run python -m pytest -v
```

### Test Coverage Areas

The V1 test suite contains 122 automated tests covering:

- AST-based vulnerability detection.
- Positive and negative detection cases.
- Secret sanitization.
- LLM integration using mocked responses.
- Structured output validation.
- Safe metadata construction.
- Output guardrails.
- Hybrid analysis orchestration.
- AI response caching and fallback behavior.
- CLI functionality.
- REST API behavior and request validation.

## Continuous Integration

GitHub Actions automatically validates the project on pushes and pull requests targeting the main branch.

```mermaid
flowchart TD
    A[Git Push or Pull Request] --> B[Install Python and uv]
    B --> C[Install Locked Dependencies]
    C --> D[Run Automated Tests]
    D --> E[Build Docker Image]
    E --> F[Start Container]
    F --> G[Validate Health Endpoint]
    G --> H[Validate Static Security Scan]
    H --> I[Collect Logs and Cleanup]
```

The CI pipeline includes:

1. Dependency installation using the lockfile.
2. Automated Python tests.
3. Docker image construction.
4. Container startup and health validation.
5. REST API smoke testing.
6. Container log collection and cleanup.

The CI pipeline does not require real OpenAI credentials. AI integration tests use mocked responses, while container smoke tests validate static analysis.

## Project Structure

```text
sentinel-ai/
├── .github/
│   └── workflows/
│       └── ci.yml
├── sentinel/
│   ├── analyzer.py
│   ├── api.py
│   ├── api_models.py
│   ├── cli.py
│   ├── config.py
│   ├── engine.py
│   ├── guardrails.py
│   ├── llm.py
│   ├── metadata.py
│   ├── models.py
│   ├── prompts.py
│   ├── rules.py
│   ├── sanitizer.py
│   └── scanner.py
├── tests/
├── examples/
├── vulnerable_app/
├── main.py
├── Dockerfile
├── compose.yaml
├── .dockerignore
├── .env.example
├── pyproject.toml
├── uv.lock
└── README.md
```

## Engineering Decisions

| Decision | Rationale |
|---|---|
| AST-based detection | Deterministic identification of supported insecure patterns |
| Hybrid architecture | Separates detection from AI-generated guidance |
| Metadata-only AI requests | Minimizes external source code exposure |
| Structured outputs | Enables predictable application integration |
| Controlled code examples | Reduces unsafe generated remediation examples |
| Per-rule caching | Reduces redundant AI requests |
| Graceful degradation | Preserves core functionality during AI failures |
| Test-driven development | Supports incremental implementation and regression prevention |
| Containerization | Improves environment consistency and portability |
| Continuous integration | Automatically validates repository changes |

## Known Limitations

SentinelAI V1 is a portfolio-oriented security engineering project and is not intended to replace comprehensive enterprise security assessment tools.

Current limitations include:

- Python-only source code analysis.
- Seven pattern-based security rules.
- No comprehensive interprocedural or data-flow analysis.
- Potential false positives and false negatives.
- Limited detection of aliases and dynamically constructed patterns.
- AI guidance is based on rule metadata rather than full source code context.
- AI-generated explanations are not independently verified.
- Output guardrails control code examples but do not guarantee the correctness of all generated text.
- API authentication, rate limiting, and production-grade request controls are not implemented.
- No independent security audit or formal detection accuracy benchmark has been completed.

The application should be used as a complementary security analysis tool with human oversight.

## Future Roadmap

Potential future enhancements include:

- Expanded vulnerability detection rules.
- Data-flow and taint analysis.
- Multi-language support.
- Detection accuracy evaluation datasets.
- SARIF-compatible security reports.
- Repository-level scanning integrations.
- Enhanced AI evaluation and observability.
- Production-grade API security controls.
- Dependency vulnerability scanning.

## Project Objectives

SentinelAI was developed as an applied AI Engineering and Software Engineering portfolio project demonstrating:

- Practical LLM integration.
- Security-aware AI system design.
- Deterministic and probabilistic component orchestration.
- Structured response validation.
- Defensive software architecture.
- Automated testing.
- REST API development.
- Containerization.
- Continuous integration.

## Author

**Cleyton Adona**

Software Engineering | Applied AI Engineering | System Integration

GitHub: https://github.com/cleytonAdona

## Project Status

Version 1.0.0 — Functional portfolio MVP.

Developed for educational, research, and professional portfolio purposes.
