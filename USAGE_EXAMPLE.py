# -*- coding: utf-8 -*-
"""
Simple Usage Example for Practical Hybrid Wazuh Intrusion Detection System
"""

from practical_hybrid_wazuh_system import PracticalHybridWazuhSystem

def main():
    # Initialize the system
    print("🚀 Initializing Hybrid Wazuh Intrusion Detection System...")
    system = PracticalHybridWazuhSystem()
    
    if system.models is None:
        print("❌ Failed to load models!")
        return
    
    print("✅ System ready!")
    
    # Example 1: Single log prediction
    print("\n" + "="*60)
    print("EXAMPLE 1: Single Log Prediction")
    print("="*60)
    
    # Your Wazuh log entry (using your actual column structure)
    log_entry = {
        'timestamp': 'Aug 02, 2025 @ 16:39:28.000',
        'agent.name': 'wazuh-agent',
        'rule.mitre.id': 'T1110',
        'rule.mitre.tactic': 'Credential Access',
        'rule.description': 'PAM: Multiple failed logins in a small period of time.',
        'rule.level': '10',
        'rule.id': '5551',
        'rule.mitre.technique': 'Brute Force'
    }
    
    # Make prediction
    result = system.predict_single_log(log_entry)
    
    # Display results
    print(f"📝 Log Description: {log_entry['rule.description']}")
    print(f"🔍 Rule Level: {log_entry['rule.level']}")
    print(f"🎯 Final Prediction: {result['final_prediction']}")
    print(f"📊 Confidence: {result['final_confidence']:.3f}")
    print(f"🤖 Primary Model: {result['primary_model']}")
    
    # Example 2: Batch prediction
    print("\n" + "="*60)
    print("EXAMPLE 2: Batch Prediction")
    print("="*60)
    
    # Multiple log entries
    log_entries = [
        {
            'timestamp': 'Aug 02, 2025 @ 12:24:00.000',
            'agent.name': 'debian',
            'rule.mitre.id': 'T1078',
            'rule.mitre.tactic': 'Persistence, Privilege Escalation, Defense Evasion',
            'rule.description': 'PAM: Login session opened.',
            'rule.level': '3',
            'rule.id': '5501',
            'rule.mitre.technique': 'Valid Accounts'
        },
        {
            'timestamp': 'Aug 02, 2025 @ 14:37:02.000',
            'agent.name': 'debian',
            'rule.mitre.id': 'T1609',
            'rule.mitre.tactic': 'Defense Evasion',
            'rule.description': 'PAM misconfiguration: cannot open shared object.',
            'rule.level': '4',
            'rule.id': '5553',
            'rule.mitre.technique': 'Container Administration Command'
        },
        {
            'timestamp': 'Aug 02, 2025 @ 10:14:03.000',
            'agent.name': 'centos',
            'rule.mitre.id': 'T1110.001',
            'rule.mitre.tactic': 'Credential Access',
            'rule.description': 'PAM: Attempt to login with an invalid user.',
            'rule.level': '5',
            'rule.id': '5504',
            'rule.mitre.technique': 'Brute Force: Password Guessing'
        }
    ]
    
    # Make batch predictions
    results = system.predict_batch(log_entries)
    
    # Display batch results
    for i, (log_entry, result) in enumerate(zip(log_entries, results), 1):
        print(f"\n📋 Log {i}:")
        print(f"   Description: {log_entry['rule.description']}")
        print(f"   Level: {log_entry['rule.level']}")
        print(f"   🎯 Prediction: {result['final_prediction']}")
        print(f"   📊 Confidence: {result['final_confidence']:.3f}")
        print(f"   🤖 Model: {result['primary_model']}")
    
    # Example 3: Integration with your existing system
    print("\n" + "="*60)
    print("EXAMPLE 3: Integration Code")
    print("="*60)
    
    print("""
# How to integrate with your existing system:

# 1. Initialize once (at startup)
system = PracticalHybridWazuhSystem()

# 2. For each Wazuh log you receive:
def process_wazuh_log(log_data):
    # Your log_data should have these columns:
    # - timestamp
    # - agent.name
    # - rule.mitre.id
    # - rule.mitre.tactic
    # - rule.description
    # - rule.level
    # - rule.id
    # - rule.mitre.technique
    
    result = system.predict_single_log(log_data)
    
    if 'error' not in result:
        attack_type = result['final_prediction']
        confidence = result['final_confidence']
        primary_model = result['primary_model']
        
        # Take action based on prediction
        if confidence > 0.8:
            print(f"🚨 HIGH CONFIDENCE ALERT: {attack_type}")
            # Trigger your alert system
        elif confidence > 0.6:
            print(f"⚠️ MEDIUM CONFIDENCE ALERT: {attack_type}")
            # Log for monitoring
        else:
            print(f"ℹ️ LOW CONFIDENCE: {attack_type}")
            # Log for review
    
    return result

# 3. For batch processing:
def process_log_batch(log_entries):
    results = system.predict_batch(log_entries)
    return results
""")
    
    print("\n✅ Usage examples completed!")

if __name__ == "__main__":
    main()
