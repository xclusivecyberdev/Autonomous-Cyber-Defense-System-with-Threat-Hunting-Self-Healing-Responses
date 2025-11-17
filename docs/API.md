# ACDS API Documentation

## Base URL

```
http://localhost:8000
```

## Authentication

All API requests require JWT authentication:

```bash
curl -H "Authorization: Bearer <token>" http://localhost:8000/api/detections
```

## Endpoints

### Health Check

```http
GET /health
```

Response:
```json
{
  "status": "healthy",
  "timestamp": "2025-01-17T10:00:00Z",
  "components": {
    "ingestion": "running",
    "detection": "running",
    "response": "running"
  }
}
```

### Get Detections

```http
GET /api/detections?limit=100&severity=high
```

Parameters:
- `limit` (optional): Number of results (default: 100)
- `severity` (optional): Filter by severity (low, medium, high, critical)
- `from` (optional): Start timestamp (ISO 8601)
- `to` (optional): End timestamp (ISO 8601)

Response:
```json
{
  "detections": [
    {
      "id": "det_123",
      "timestamp": "2025-01-17T10:00:00Z",
      "threat_type": "lateral_movement",
      "severity": "high",
      "confidence": 0.95,
      "features": {
        "source_ip": "10.0.1.50",
        "destination_ip": "10.0.2.100",
        "user": "compromised_user"
      },
      "recommendations": ["Investigate user account", "Check for unauthorized access"]
    }
  ],
  "total": 1,
  "page": 1
}
```

### Get Statistics

```http
GET /api/stats
```

Response:
```json
{
  "events_ingested": 1000000,
  "detections": 150,
  "responses_executed": 75,
  "uptime_seconds": 86400,
  "detection_rate": 0.015
}
```

### Get MITRE ATT&CK Coverage

```http
GET /api/mitre-attack
```

Response:
```json
{
  "techniques": [
    {
      "id": "T1021",
      "name": "Remote Services",
      "tactic": "Lateral Movement",
      "detections": 5,
      "coverage": true
    }
  ],
  "total_coverage": 85,
  "tactics_covered": 12
}
```

### Execute Manual Response

```http
POST /api/response/execute
```

Request:
```json
{
  "action": "block_ip",
  "parameters": {
    "ip": "203.0.113.10",
    "duration": 3600
  },
  "reason": "Manual intervention"
}
```

Response:
```json
{
  "status": "success",
  "execution_id": "exec_456",
  "message": "Action executed successfully"
}
```

### Rollback Action

```http
POST /api/response/rollback
```

Request:
```json
{
  "execution_id": "exec_456"
}
```

## WebSocket API

Real-time event streaming:

```javascript
const ws = new WebSocket('ws://localhost:8000/ws/events');

ws.onmessage = (event) => {
  const detection = JSON.parse(event.data);
  console.log('New detection:', detection);
};
```

## Rate Limits

- 100 requests per minute per IP
- 1000 requests per hour per API key

## Error Responses

```json
{
  "error": {
    "code": "INVALID_REQUEST",
    "message": "Missing required parameter: severity",
    "details": {}
  }
}
```

Error Codes:
- `INVALID_REQUEST`: Malformed request
- `UNAUTHORIZED`: Authentication failed
- `FORBIDDEN`: Insufficient permissions
- `NOT_FOUND`: Resource not found
- `RATE_LIMITED`: Rate limit exceeded
- `INTERNAL_ERROR`: Server error
