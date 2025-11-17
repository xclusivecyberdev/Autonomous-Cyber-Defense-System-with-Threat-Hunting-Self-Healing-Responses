# Contributing to ACDS

Thank you for your interest in contributing to the Autonomous Cyber Defense System!

## How to Contribute

### Reporting Bugs

- Use GitHub Issues to report bugs
- Include detailed steps to reproduce
- Provide system information (OS, Python version, etc.)
- Include relevant log excerpts

### Feature Requests

- Open a GitHub Issue with the "enhancement" label
- Describe the feature and its use case
- Explain why it would be valuable

### Pull Requests

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes
4. Add tests for new functionality
5. Run tests: `pytest tests/`
6. Commit with clear messages
7. Push and create a Pull Request

### Code Style

- Follow PEP 8 for Python code
- Use type hints where appropriate
- Add docstrings to functions and classes
- Keep functions focused and concise

### Testing

```bash
# Run unit tests
pytest tests/unit/

# Run integration tests
pytest tests/integration/

# Check coverage
pytest --cov=acds tests/
```

### Documentation

- Update relevant documentation for any changes
- Add examples for new features
- Keep README.md up to date

## Development Setup

```bash
# Clone repository
git clone <repo-url>
cd Autonomous-Cyber-Defense-System-with-Threat-Hunting-Self-Healing-Responses

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
pip install -r requirements-dev.txt

# Install pre-commit hooks
pre-commit install
```

## License

By contributing, you agree that your contributions will be licensed under the Apache 2.0 License.
