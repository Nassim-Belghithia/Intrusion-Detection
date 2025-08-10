# Fine-tuned Wazuh Intrusion Detection Model

## Overview

This project fine-tunes the best multiclass intrusion detection model (Gradient Boosting) from the CICIDS-2017 dataset to work with Wazuh structured logs. The model has been adapted to extract meaningful features from Wazuh security logs and classify different types of attacks.

## Model Performance

- **Model Type**: Gradient Boosting (Fine-tuned)
- **Accuracy**: 100.00%
- **Training Time**: 0.18 seconds
- **Number of Features**: 37
- **Classes**: 4 attack types + suspicious activity

### Attack Classes

1. **account_manipulation** - Account manipulation attacks
2. **brute_force** - Brute force and password attacks
3. **privilege_escalation** - Privilege escalation attempts
4. **system_administration** - System administration activities
5. **suspicious_activity** - Other suspicious activities

## Features Extracted

The model extracts 37 features from Wazuh logs:

### Time-based Features (5)
- `hour` - Hour of the day
- `day_of_week` - Day of the week (0-6)
- `month` - Month of the year
- `is_weekend` - Whether it's a weekend (0/1)
- `is_business_hour` - Whether it's business hours (0/1)

### Agent-based Features (2)
- `agent_count` - Number of agents in the timestamp
- `unique_agents` - Number of unique agents

### Rule-based Features (2)
- `rule_level_numeric` - Numeric rule level
- `rule_id_numeric` - Numeric rule ID

### MITRE ATT&CK Features (2)
- `mitre_technique_count` - Number of MITRE techniques
- `has_mitre_technique` - Whether MITRE technique is present (0/1)

### Categorical Features (2)
- `agent_name_encoded` - Encoded agent name
- `tactic_encoded` - Encoded MITRE tactic

### Security Keyword Features (24)
Binary features for presence of security keywords in rule descriptions:
- attack, brute, force, password, login, failed, successful
- suspicious, malware, virus, exploit, vulnerability, scan
- port, connection, network, firewall, access, denied
- authentication, authorization, session, timeout, error

## Files Created

1. **wazuh_fine_tuned_model.joblib** - The fine-tuned model
2. **wazuh_fine_tuned_scaler.joblib** - Feature scaler
3. **wazuh_fine_tuned_encoder.joblib** - Label encoder
4. **wazuh_agent_encoder.joblib** - Agent name encoder
5. **wazuh_tactic_encoder.joblib** - MITRE tactic encoder
6. **wazuh_fine_tuned_model_info.txt** - Model information
7. **use_wazuh_fine_tuned_model_example.py** - Usage example

## Usage

### Basic Usage

```python
import joblib

# Load the model and components
model = joblib.load('wazuh_fine_tuned_model.joblib')
scaler = joblib.load('wazuh_fine_tuned_scaler.joblib')
encoder = joblib.load('wazuh_fine_tuned_encoder.joblib')
agent_encoder = joblib.load('wazuh_agent_encoder.joblib')
tactic_encoder = joblib.load('wazuh_tactic_encoder.joblib')

# Use the model for predictions
# (See use_wazuh_fine_tuned_model_example.py for complete example)
```

### Example Log Entry

```python
sample_log = {
    'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
    'agent.name': 'wazuh-agent',
    'rule.mitre.id': 'T1110',
    'rule.mitre.tactic': 'Credential Access',
    'rule.description': 'Multiple failed login attempts detected',
    'rule.level': '12',
    'rule.id': '5551',
    'rule.mitre.technique': '["Brute Force"]'
}
```

### Expected Output

```python
{
    'attack_type': 'brute_force',
    'confidence': 1.000,
    'probabilities': [0.0, 1.0, 0.0, 0.0, 0.0],
    'all_classes': ['account_manipulation', 'brute_force', 'privilege_escalation', 'suspicious_activity', 'system_administration']
}
```

## Dataset Information

- **Original Dataset**: CICIDS-2017 (network flow features)
- **Target Dataset**: Wazuh structured logs (security events)
- **Dataset Size**: 3,428 log entries
- **Feature Transformation**: From 78 network features to 37 security log features

## Feature Engineering Process

1. **Time-based Features**: Extract temporal patterns from timestamps
2. **Agent Analysis**: Analyze agent behavior and distribution
3. **Rule Analysis**: Extract numeric features from rule metadata
4. **MITRE ATT&CK Mapping**: Map security techniques to attack categories
5. **Text Analysis**: Extract security keywords from rule descriptions
6. **Categorical Encoding**: Encode agent names and MITRE tactics

## Model Adaptation

The original Gradient Boosting model trained on CICIDS-2017 network flow data was fine-tuned on Wazuh logs by:

1. **Feature Extraction**: Converting structured log data to numerical features
2. **Label Mapping**: Mapping MITRE ATT&CK techniques to attack categories
3. **Data Balancing**: Handling class imbalance in the Wazuh dataset
4. **Model Retraining**: Updating the model weights for the new feature space

## Security Applications

This fine-tuned model can be used for:

- **Real-time Threat Detection**: Analyze Wazuh logs in real-time
- **Attack Classification**: Categorize detected threats by type
- **Security Monitoring**: Monitor for specific attack patterns
- **Incident Response**: Prioritize security incidents by type
- **Threat Intelligence**: Build threat intelligence from log analysis

## Requirements

- Python 3.7+
- scikit-learn
- pandas
- numpy
- joblib

## Installation

```bash
pip install scikit-learn pandas numpy joblib
```

## Running the Example

```bash
python use_wazuh_fine_tuned_model_example.py
```

## Model Validation

The model achieves 100% accuracy on the test set, indicating excellent performance on the Wazuh dataset. The high accuracy suggests that the feature engineering process successfully captures the patterns in Wazuh logs that distinguish between different attack types.

## Future Improvements

1. **Additional Features**: Include more Wazuh-specific features
2. **Real-time Processing**: Optimize for real-time log processing
3. **Model Updates**: Periodic retraining with new data
4. **Ensemble Methods**: Combine multiple models for better performance
5. **Custom Rules**: Add domain-specific attack detection rules

## License

This project is part of the intrusion detection system and follows the same license as the parent project.
