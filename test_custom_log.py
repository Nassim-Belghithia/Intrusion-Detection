# -*- coding: utf-8 -*-
"""
Custom Wazuh Log Entry Tester
Test your own Wazuh log entries with the enhanced intrusion detection system
"""

from enhanced_practical_hybrid_system import EnhancedPracticalHybridWazuhSystem

def test_custom_log():
    """Test a custom Wazuh log entry"""
    print("🔍 CUSTOM WAZUH LOG ENTRY TESTER")
    print("=" * 50)
    
    # Initialize the system
    print("📡 Loading Enhanced System...")
    system = EnhancedPracticalHybridWazuhSystem()
    
    if system.models is None:
        print("❌ Error: Failed to load models")
        return
    
    print("✅ System Ready!")
    print()
    
    # Example custom log entry - MODIFY THIS SECTION
    # custom_log = {
    #     'timestamp': '2025-01-15 @ 12:00:00.000',
    #     'agent.name': 'your-server-name',
    #     'rule.mitre.id': 'T1110',  # MITRE ATT&CK ID
    #     'rule.mitre.tactic': 'Credential Access',  # MITRE Tactic
    #     'rule.description': 'Your custom log description here',  # Log description
    #     'rule.level': '10',  # Rule level (0-16)
    #     'rule.id': '9999',  # Rule ID
    #     'rule.mitre.technique': 'Your Technique'  # MITRE Technique
    # }
    custom_log = {
    'timestamp': '2025-03-10 @ 22:45:00.000',
    'agent.name': 'web-firewall-01',
    'rule.mitre.id': 'T1499',  # MITRE ATT&CK ID pour Network Denial of Service
    'rule.mitre.tactic': 'Impact',
    'rule.description': 'High volume of HTTP requests detected from multiple IP addresses, possible DDoS attack',
    'rule.level': '16',  # Niveau critique
    'rule.id': '9001',
    'rule.mitre.technique': 'Network Denial of Service'
    }



    
    print("📋 Your Custom Log Entry:")
    for key, value in custom_log.items():
        print(f"   {key}: {value}")
    
    print("\n🔍 Testing Detection...")
    
    # Get prediction
    result = system.predict_single_log(custom_log)
    
    if 'error' in result:
        print(f"❌ Error: {result['error']}")
        return
    
    # Display results
    detected_attack_type = result['feature_analysis']['detected_attack_type']
    confidence = result['final_confidence']
    
    print("\n🎯 RESULTS:")
    print(f"   🎯 Attack Type: {detected_attack_type}")
    print(f"   📊 Confidence: {confidence:.3f}")
    print(f"   🤖 Primary Model: {result['primary_model']}")
    
    # Show individual model predictions
    print(f"\n📊 Model Details:")
    print(f"   Wazuh: {result['wazuh_prediction']['attack_type']} (confidence: {result['wazuh_prediction']['confidence']:.3f})")
    print(f"   CICIDS: {result['cicids_prediction']['attack_type']} (confidence: {result['cicids_prediction']['confidence']:.3f})")

if __name__ == "__main__":
    test_custom_log()
    print("\n✅ Test Complete!")
