# -*- coding: utf-8 -*-
"""
Enhanced Wazuh Intrusion Detection System - Simplified Output
Demonstrates the enhanced system's capabilities with clean, simple results
"""

from enhanced_practical_hybrid_system import EnhancedPracticalHybridWazuhSystem
import time
import json

def main():
    """Main demonstration function with simplified output"""
    print("🚀 ENHANCED WAZUH INTRUSION DETECTION SYSTEM")
    print("=" * 60)
    print("🎯 Simplified Attack Detection Results")
    print("=" * 60)
    
    # Initialize the enhanced system
    print("📡 Initializing Enhanced System...")
    system = EnhancedPracticalHybridWazuhSystem()
    
    if system.models is None:
        print("❌ Error: Failed to load models")
        return
    
    print("✅ Enhanced System Ready!")
    print()
    
    # Real-world attack scenarios
    scenarios = [
        {
            'name': 'Enterprise SSH Brute Force Attack',
            'description': 'Multiple failed SSH login attempts from external IPs',
            'log': {
                'timestamp': '2025-01-15 @ 14:30:25.000',
                'agent.name': 'prod-ssh-server-01',
                'rule.mitre.id': 'T1110',
                'rule.mitre.tactic': 'Credential Access',
                'rule.description': 'Multiple failed SSH login attempts detected from IP 203.0.113.45. User: admin, root, test',
                'rule.level': '14',
                'rule.id': '5551',
                'rule.mitre.technique': 'Brute Force'
            }
        },
        {
            'name': 'Web Application SQL Injection',
            'description': 'SQL injection attempt in customer portal',
            'log': {
                'timestamp': '2025-01-15 @ 16:45:12.000',
                'agent.name': 'web-app-prod-01',
                'rule.mitre.id': 'T1190',
                'rule.mitre.tactic': 'Initial Access',
                'rule.description': 'SQL injection attempt detected in login form. Payload: " OR 1=1--"',
                'rule.level': '15',
                'rule.id': '7003',
                'rule.mitre.technique': 'Exploit Public-Facing Application'
            }
        },
        {
            'name': 'DDoS Attack on Web Infrastructure',
            'description': 'High volume traffic overwhelming web servers',
            'log': {
                'timestamp': '2025-01-15 @ 18:20:00.000',
                'agent.name': 'web-load-balancer-01',
                'rule.mitre.id': 'T1499',
                'rule.mitre.tactic': 'Impact',
                'rule.description': 'High volume of HTTP requests detected from multiple IPs. Rate: 10,000 req/sec',
                'rule.level': '16',
                'rule.id': '7001',
                'rule.mitre.technique': 'Network Denial of Service'
            }
        },
        {
            'name': 'Network Port Scanning Activity',
            'description': 'Comprehensive port scan from suspicious source',
            'log': {
                'timestamp': '2025-01-15 @ 20:15:30.000',
                'agent.name': 'network-firewall-01',
                'rule.mitre.id': 'T1046',
                'rule.mitre.tactic': 'Discovery',
                'rule.description': 'Port scan detected from 198.51.100.67. Ports: 22, 80, 443, 3306, 5432, 8080',
                'rule.level': '10',
                'rule.id': '7004',
                'rule.mitre.technique': 'Network Service Scanning'
            }
        },
        {
            'name': 'Database Access Attempt',
            'description': 'Unauthorized database connection attempt',
            'log': {
                'timestamp': '2025-01-15 @ 22:30:15.000',
                'agent.name': 'mysql-db-01',
                'rule.mitre.id': 'T1078',
                'rule.mitre.tactic': 'Persistence, Privilege Escalation',
                'rule.description': 'Failed database connection attempt from unauthorized IP 192.168.100.50',
                'rule.level': '12',
                'rule.id': '7005',
                'rule.mitre.technique': 'Valid Accounts'
            }
        },
        {
            'name': 'Normal User Login',
            'description': 'Successful user authentication',
            'log': {
                'timestamp': '2025-01-15 @ 09:15:00.000',
                'agent.name': 'auth-server-01',
                'rule.mitre.id': 'T1078',
                'rule.mitre.tactic': 'Persistence, Privilege Escalation, Defense Evasion',
                'rule.description': 'PAM: Login session opened for user john.doe from 10.0.1.100',
                'rule.level': '3',
                'rule.id': '7006',
                'rule.mitre.technique': 'Valid Accounts'
            }
        },
        {
            'name': 'CUSTOM TEST - Your Log Entry Here',
            'description': 'Test your own Wazuh log entry',
            'log': {
                'timestamp': '2025-01-15 @ 12:00:00.000',
                'agent.name': 'your-server-name',
                'rule.mitre.id': 'T1110',  # Change this to your MITRE ID
                'rule.mitre.tactic': 'Credential Access',  # Change this
                'rule.description': 'Your custom log description here',  # Change this
                'rule.level': '10',  # Change this (0-16)
                'rule.id': '9999',  # Change this
                'rule.mitre.technique': 'Your Technique'  # Change this
            }
        }
    ]
    
    print("🔍 Testing Enhanced System with Real-World Scenarios")
    print("=" * 60)
    print()
    
    results = []
    total_time = 0
    
    for i, scenario in enumerate(scenarios, 1):
        print(f"📋 Test Case {i}: {scenario['name']}")
        
        # Time the prediction
        start_time = time.time()
        result = system.predict_single_log(scenario['log'])
        end_time = time.time()
        processing_time = end_time - start_time
        total_time += processing_time
        
        if 'error' in result:
            print(f"❌ Error: {result['error']}")
            continue
        
        # Get the detected attack type from feature analysis
        detected_attack_type = result['feature_analysis']['detected_attack_type']
        confidence = result['final_confidence']
        
        # Display simplified results
        print(f"   🎯 Attack Type: {detected_attack_type}")
        print(f"   📊 Confidence: {confidence:.3f}")
        print()
        
        results.append(result)
    
    # Simple summary
    print("=" * 60)
    print("📊 SUMMARY")
    print("=" * 60)
    
    if results:
        avg_confidence = sum(r['final_confidence'] for r in results) / len(results)
        print(f"🎯 Average Confidence: {avg_confidence:.3f}")
        print(f"⏱️ Total Processing Time: {total_time:.3f}s")
        
        # Attack type distribution
        attack_types = {}
        for r in results:
            attack_type = r['feature_analysis']['detected_attack_type']
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
        
        print(f"🔍 Detected Attack Types: {dict(attack_types)}")
    
    print("\n✅ Enhanced System Testing Complete!")

def demonstrate_feature_extraction():
    """Demonstrate the enhanced feature extraction capabilities"""
    print("\n" + "=" * 60)
    print("🔬 FEATURE EXTRACTION DEMO")
    print("=" * 60)
    
    system = EnhancedPracticalHybridWazuhSystem()
    if system.models is None:
        return
    
    # Sample log entry
    sample_log = {
        'timestamp': '2025-01-15 @ 14:30:25.000',
        'agent.name': 'prod-ssh-server-01',
        'rule.mitre.id': 'T1110',
        'rule.mitre.tactic': 'Credential Access',
        'rule.description': 'Multiple failed SSH login attempts detected',
        'rule.level': '14',
        'rule.id': '5551',
        'rule.mitre.technique': 'Brute Force'
    }
    
    print("📋 Sample Log Entry:")
    for key, value in sample_log.items():
        print(f"   {key}: {value}")
    
    print("\n🔍 Feature Analysis:")
    analysis = system.analyze_feature_importance(sample_log)
    
    if 'error' not in analysis:
        print(f"   🎯 Attack Type: {analysis['detected_attack_type']}")
        print(f"   📊 Wazuh Features: {analysis['feature_counts']['wazuh']}")
        print(f"   📊 CICIDS Features: {analysis['feature_counts']['cicids']}")
        
        if 'cicids_key_features' in analysis:
            print(f"   🔑 Top CICIDS Features: {list(analysis['cicids_key_features'].keys())[:5]}")

if __name__ == "__main__":
    main()
    demonstrate_feature_extraction()
    print("\n🎉 Enhanced System Demo Complete!")
