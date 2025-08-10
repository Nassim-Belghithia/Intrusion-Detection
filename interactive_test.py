# -*- coding: utf-8 -*-
"""
Interactive Wazuh Log Entry Tester
Input your Wazuh log details and test them interactively
"""

from enhanced_practical_hybrid_system import EnhancedPracticalHybridWazuhSystem

def get_user_input():
    """Get Wazuh log details from user input"""
    print("🔍 INTERACTIVE WAZUH LOG TESTER")
    print("=" * 50)
    print("Enter your Wazuh log details:")
    print()
    
    # Get user input
    timestamp = input("📅 Timestamp (e.g., 2025-01-15 @ 12:00:00.000): ").strip()
    agent_name = input("🖥️  Agent Name (e.g., web-server-01): ").strip()
    mitre_id = input("🎯 MITRE ID (e.g., T1110): ").strip()
    tactic = input("📋 MITRE Tactic (e.g., Credential Access): ").strip()
    description = input("📝 Rule Description: ").strip()
    rule_level = input("⚠️  Rule Level (0-16): ").strip()
    rule_id = input("🆔 Rule ID: ").strip()
    technique = input("🔧 MITRE Technique: ").strip()
    
    # Create log entry
    log_entry = {
        'timestamp': timestamp or '2025-01-15 @ 12:00:00.000',
        'agent.name': agent_name or 'your-server-name',
        'rule.mitre.id': mitre_id or 'T1110',
        'rule.mitre.tactic': tactic or 'Credential Access',
        'rule.description': description or 'Your custom log description',
        'rule.level': rule_level or '10',
        'rule.id': rule_id or '9999',
        'rule.mitre.technique': technique or 'Your Technique'
    }
    
    return log_entry

def test_log_entry(log_entry):
    """Test a specific log entry"""
    print("\n📡 Loading Enhanced System...")
    system = EnhancedPracticalHybridWazuhSystem()
    
    if system.models is None:
        print("❌ Error: Failed to load models")
        return
    
    print("✅ System Ready!")
    print("\n🔍 Testing Detection...")
    
    # Get prediction
    result = system.predict_single_log(log_entry)
    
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

def main():
    """Main interactive function"""
    try:
        while True:
            log_entry = get_user_input()
            
            print(f"\n📋 Your Log Entry:")
            for key, value in log_entry.items():
                print(f"   {key}: {value}")
            
            test_log_entry(log_entry)
            
            # Ask if user wants to test another
            print("\n" + "=" * 50)
            another = input("🧪 Test another log entry? (y/n): ").strip().lower()
            if another not in ['y', 'yes']:
                break
            print()
        
        print("\n✅ Testing Complete!")
        
    except KeyboardInterrupt:
        print("\n\n👋 Goodbye!")

if __name__ == "__main__":
    main()
