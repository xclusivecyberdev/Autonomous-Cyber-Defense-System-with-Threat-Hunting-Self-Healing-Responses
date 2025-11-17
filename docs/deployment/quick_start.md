# ACDS Quick Start Guide

## Prerequisites

- Docker & Docker Compose
- 8GB+ RAM
- Python 3.9+
- Linux/macOS (Windows WSL2 supported)

## Installation Steps

### 1. Clone Repository

```bash
git clone <repository-url>
cd Autonomous-Cyber-Defense-System-with-Threat-Hunting-Self-Healing-Responses
```

### 2. Configure Environment

```bash
cp .env.example .env
# Edit .env with your configuration
```

### 3. Start Infrastructure

```bash
docker-compose up -d
```

This starts:
- Kafka (event streaming)
- Redis (caching)
- TimescaleDB (metrics)
- Elasticsearch (event storage)
- Prometheus (monitoring)
- Grafana (visualization)

### 4. Install Python Dependencies

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 5. Initialize System

```bash
python scripts/init_system.py
```

### 6. Start ACDS

```bash
python main.py
```

## Access Points

- **Dashboard**: http://localhost:8080
- **API Documentation**: http://localhost:8000/docs
- **Grafana**: http://localhost:3000 (admin/admin)
- **Prometheus**: http://localhost:9090

## Quick Test

Send test syslog message:

```bash
echo "<134>$(date --rfc-3339=seconds) testhost test: Test message" | nc -u localhost 514
```

## Kubernetes Deployment

```bash
kubectl apply -f deployment/kubernetes/
```

## Configuration

Edit `config/acds_config.yaml` to customize:

- Detection sensitivity
- Response mode (automatic/manual)
- Kill-switch settings
- Data sources

## Troubleshooting

**Kafka not connecting:**
```bash
docker-compose logs kafka
```

**Logs not ingesting:**
```bash
tail -f logs/acds_*.log
```

**ML models not loading:**
```bash
ls detection/ml_models/trained/
```

## Next Steps

- Review [Architecture Documentation](../architecture/system_overview.md)
- Configure [Playbooks](../playbooks/development.md)
- Train [ML Models](../ml/training.md)
- Set up [Integrations](../integrations/README.md)
