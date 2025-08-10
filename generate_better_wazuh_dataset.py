# -*- coding: utf-8 -*-
"""
Generate Better Wazuh Dataset - Create diverse attack scenarios
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import json

def generate_better_wazuh_dataset():
    """Generate a comprehensive Wazuh dataset with diverse attack types"""
    print("=== Generating Better Wazuh Dataset ===\n")
    
    # Set random seed for reproducibility
    np.random.seed(42)
    random.seed(42)
    
    # Define attack scenarios with better diversity
    attack_scenarios = [
        # Brute Force Attacks (30% of dataset)
        {
            'name': 'Brute Force: SSH Password Guessing',
            'technique': '["Brute Force: Password Guessing"]',
            'tactic': 'Credential Access',
            'description': 'Multiple failed SSH login attempts detected from IP',
            'level': '12',
            'count': 800,
            'attack_type': 'brute_force'
        },
        {
            'name': 'Brute Force: Web Application Login',
            'technique': '["Brute Force: Password Guessing"]',
            'tactic': 'Credential Access',
            'description': 'Repeated failed login attempts to web application',
            'level': '11',
            'count': 600,
            'attack_type': 'brute_force'
        },
        {
            'name': 'Brute Force: Database Access',
            'technique': '["Brute Force: Password Guessing"]',
            'tactic': 'Credential Access',
            'description': 'Multiple failed database connection attempts',
            'level': '13',
            'count': 400,
            'attack_type': 'brute_force'
        },
        
        # Privilege Escalation Attacks (25% of dataset)
        {
            'name': 'Valid Accounts: Admin Access',
            'technique': '["Valid Accounts"]',
            'tactic': 'Privilege Escalation',
            'description': 'Valid account used for administrative access',
            'level': '10',
            'count': 700,
            'attack_type': 'privilege_escalation'
        },
        {
            'name': 'Valid Accounts: Service Account Abuse',
            'technique': '["Valid Accounts"]',
            'tactic': 'Privilege Escalation',
            'description': 'Service account used for privilege escalation',
            'level': '11',
            'count': 500,
            'attack_type': 'privilege_escalation'
        },
        {
            'name': 'Valid Accounts: Domain Admin Access',
            'technique': '["Valid Accounts"]',
            'tactic': 'Privilege Escalation',
            'description': 'Domain account used for elevated privileges',
            'level': '12',
            'count': 300,
            'attack_type': 'privilege_escalation'
        },
        
        # Account Manipulation Attacks (20% of dataset)
        {
            'name': 'Account Manipulation: Permission Changes',
            'technique': '["Account Manipulation"]',
            'tactic': 'Persistence',
            'description': 'User account permissions modified without authorization',
            'level': '11',
            'count': 600,
            'attack_type': 'account_manipulation'
        },
        {
            'name': 'Account Manipulation: Group Membership',
            'technique': '["Account Manipulation"]',
            'tactic': 'Persistence',
            'description': 'Unauthorized addition to privileged groups',
            'level': '10',
            'count': 400,
            'attack_type': 'account_manipulation'
        },
        {
            'name': 'Account Manipulation: Password Changes',
            'technique': '["Account Manipulation"]',
            'tactic': 'Persistence',
            'description': 'Suspicious password change activity detected',
            'level': '12',
            'count': 300,
            'attack_type': 'account_manipulation'
        },
        
        # System Administration Activities (15% of dataset)
        {
            'name': 'Container Administration: Docker Commands',
            'technique': '["Container Administration Command"]',
            'tactic': 'Execution',
            'description': 'Docker container administration commands executed',
            'level': '8',
            'count': 400,
            'attack_type': 'system_administration'
        },
        {
            'name': 'Container Administration: Kubernetes Operations',
            'technique': '["Container Administration Command"]',
            'tactic': 'Execution',
            'description': 'Kubernetes cluster administration activities',
            'level': '9',
            'count': 300,
            'attack_type': 'system_administration'
        },
        {
            'name': 'System Administration: Server Management',
            'technique': '["Container Administration Command"]',
            'tactic': 'Execution',
            'description': 'Server administration and management commands',
            'level': '7',
            'count': 200,
            'attack_type': 'system_administration'
        },
        
        # Suspicious Activities (10% of dataset)
        {
            'name': 'Suspicious: Process Injection',
            'technique': '["Process Injection"]',
            'tactic': 'Defense Evasion',
            'description': 'Suspicious process injection activity detected',
            'level': '9',
            'count': 300,
            'attack_type': 'suspicious_activity'
        },
        {
            'name': 'Suspicious: Network Scanning',
            'technique': '["Network Scanning"]',
            'tactic': 'Discovery',
            'description': 'Port scanning activity detected from external source',
            'level': '8',
            'count': 250,
            'attack_type': 'suspicious_activity'
        },
        {
            'name': 'Suspicious: File System Access',
            'technique': '["File System Access"]',
            'tactic': 'Discovery',
            'description': 'Unusual file system access patterns detected',
            'level': '7',
            'count': 200,
            'attack_type': 'suspicious_activity'
        }
    ]
    
    # Agent names for diversity
    agent_names = [
        'wazuh-agent-01', 'wazuh-agent-02', 'wazuh-agent-03',
        'debian-server', 'centos-server', 'ubuntu-server',
        'web-server-01', 'web-server-02', 'db-server-01',
        'k8s-node-01', 'k8s-node-02', 'docker-host-01',
        'windows-server', 'linux-workstation', 'mac-workstation'
    ]
    
    # Rule IDs for diversity
    rule_ids = list(range(1000, 9999))
    
    # Generate timestamps over a 30-day period
    start_date = datetime(2024, 1, 1)
    end_date = datetime(2024, 1, 31)
    
    all_records = []
    
    print("Generating attack scenarios...")
    
    for scenario in attack_scenarios:
        print(f"Generating {scenario['count']} records for: {scenario['name']}")
        
        for i in range(scenario['count']):
            # Generate random timestamp
            timestamp = start_date + timedelta(
                seconds=random.randint(0, int((end_date - start_date).total_seconds()))
            )
            
            # Format timestamp
            timestamp_str = timestamp.strftime('%b %d, %Y @ %H:%M:%S.000')
            
            # Select random agent
            agent_name = random.choice(agent_names)
            
            # Generate rule ID
            rule_id = random.choice(rule_ids)
            
            # Create record
            record = {
                'timestamp': timestamp_str,
                'agent.name': agent_name,
                'rule.mitre.id': f'T{random.randint(1000, 9999)}',
                'rule.mitre.tactic': scenario['tactic'],
                'rule.description': scenario['description'],
                'rule.level': scenario['level'],
                'rule.id': str(rule_id),
                'rule.mitre.technique': scenario['technique']
            }
            
            all_records.append(record)
    
    # Convert to DataFrame
    df = pd.DataFrame(all_records)
    
    # Shuffle the dataset
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Save the dataset
    output_file = 'better_wazuh_dataset.csv'
    df.to_csv(output_file, index=False)
    
    print(f"\nDataset generated successfully!")
    print(f"Total records: {len(df)}")
    print(f"Output file: {output_file}")
    
    # Show distribution
    print("\n=== Dataset Distribution ===")
    
    # Count by attack type
    attack_counts = {}
    for scenario in attack_scenarios:
        attack_type = scenario['attack_type']
        count = scenario['count']
        attack_counts[attack_type] = attack_counts.get(attack_type, 0) + count
    
    for attack_type, count in attack_counts.items():
        percentage = (count / len(df)) * 100
        print(f"{attack_type}: {count} records ({percentage:.1f}%)")
    
    # Show unique values
    print(f"\nUnique agents: {df['agent.name'].nunique()}")
    print(f"Unique rule IDs: {df['rule.id'].nunique()}")
    print(f"Date range: {df['timestamp'].min()} to {df['timestamp'].max()}")
    
    return df

def create_enhanced_features():
    """Create additional features for better model training"""
    print("\n=== Creating Enhanced Features ===")
    
    # Load the generated dataset
    df = pd.read_csv('better_wazuh_dataset.csv')
    
    # Add enhanced features
    df_enhanced = df.copy()
    
    # Time-based features
    df_enhanced['timestamp'] = pd.to_datetime(df_enhanced['timestamp'], errors='coerce')
    df_enhanced['hour'] = df_enhanced['timestamp'].dt.hour
    df_enhanced['day_of_week'] = df_enhanced['timestamp'].dt.dayofweek
    df_enhanced['month'] = df_enhanced['timestamp'].dt.month
    df_enhanced['is_weekend'] = df_enhanced['day_of_week'].isin([5, 6]).astype(int)
    df_enhanced['is_business_hour'] = ((df_enhanced['hour'] >= 9) & (df_enhanced['hour'] <= 17)).astype(int)
    df_enhanced['is_night'] = ((df_enhanced['hour'] >= 22) | (df_enhanced['hour'] <= 6)).astype(int)
    
    # Agent-based features
    df_enhanced['agent_count'] = df_enhanced.groupby('timestamp')['agent.name'].transform('count')
    df_enhanced['unique_agents'] = df_enhanced.groupby('timestamp')['agent.name'].transform('nunique')
    
    # Rule-based features
    df_enhanced['rule_level_numeric'] = pd.to_numeric(df_enhanced['rule.level'], errors='coerce').fillna(0)
    df_enhanced['rule_id_numeric'] = pd.to_numeric(df_enhanced['rule.id'], errors='coerce').fillna(0)
    
    # MITRE ATT&CK features
    df_enhanced['mitre_technique_count'] = df_enhanced['rule.mitre.technique'].str.count(r'\[').fillna(0)
    df_enhanced['has_mitre_technique'] = df_enhanced['rule.mitre.technique'].notna().astype(int)
    
    # Enhanced text features
    df_enhanced['rule_description_clean'] = df_enhanced['rule.description'].fillna('').astype(str)
    df_enhanced['rule_description_clean'] = df_enhanced['rule_description_clean'].str.lower()
    df_enhanced['rule_description_clean'] = df_enhanced['rule_description_clean'].str.replace(r'[^\w\s]', '', regex=True)
    
    # Extended security keywords
    security_keywords = [
        'attack', 'brute', 'force', 'password', 'login', 'failed', 'successful',
        'suspicious', 'malware', 'virus', 'exploit', 'vulnerability', 'scan',
        'port', 'connection', 'network', 'firewall', 'access', 'denied',
        'authentication', 'authorization', 'session', 'timeout', 'error',
        'ssh', 'web', 'database', 'admin', 'privilege', 'escalation',
        'container', 'docker', 'kubernetes', 'process', 'injection',
        'file', 'system', 'permission', 'group', 'domain', 'service'
    ]
    
    for keyword in security_keywords:
        df_enhanced[f'keyword_{keyword}'] = df_enhanced['rule_description_clean'].str.contains(keyword).astype(int)
    
    # Create target variable with better classification
    def classify_attack_enhanced(technique_str):
        if pd.isna(technique_str):
            return 'normal'
        
        technique_str = str(technique_str).lower()
        
        if 'brute force' in technique_str or 'password guessing' in technique_str:
            return 'brute_force'
        elif 'valid accounts' in technique_str:
            return 'privilege_escalation'
        elif 'container administration' in technique_str or 'administration' in technique_str:
            return 'system_administration'
        elif 'account manipulation' in technique_str:
            return 'account_manipulation'
        elif 'process injection' in technique_str or 'network scanning' in technique_str or 'file system' in technique_str:
            return 'suspicious_activity'
        else:
            return 'suspicious_activity'
    
    df_enhanced['attack_type'] = df_enhanced['rule.mitre.technique'].apply(classify_attack_enhanced)
    
    # Save enhanced dataset
    enhanced_file = 'enhanced_wazuh_dataset.csv'
    df_enhanced.to_csv(enhanced_file, index=False)
    
    print(f"Enhanced dataset saved: {enhanced_file}")
    print(f"Enhanced features added: {len(security_keywords)} keyword features")
    print(f"Total features: {len(df_enhanced.columns)}")
    
    return df_enhanced

if __name__ == "__main__":
    # Generate the better dataset
    df = generate_better_wazuh_dataset()
    
    # Create enhanced features
    df_enhanced = create_enhanced_features()
    
    print("\n=== Dataset Generation Complete ===")
    print("Files created:")
    print("- better_wazuh_dataset.csv (raw dataset)")
    print("- enhanced_wazuh_dataset.csv (with features)")
    print("\nThe enhanced dataset is ready for training!")
