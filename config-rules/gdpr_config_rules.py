"""
AWS Config Rules for GDPR Compliance Monitoring

This module creates and manages AWS Config Rules specifically designed
for GDPR compliance monitoring and enforcement.
"""

import json
import boto3
import logging
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from botocore.exceptions import ClientError

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class ConfigRuleDefinition:
    """Defines an AWS Config Rule for compliance monitoring"""
    name: str
    description: str
    source_identifier: str
    source_owner: str
    input_parameters: Optional[Dict[str, Any]] = None
    scope: Optional[Dict[str, Any]] = None
    tags: Optional[Dict[str, str]] = None

class GDPRConfigRules:
    """Manager for GDPR-specific AWS Config Rules"""
    
    def __init__(self, region: str = 'us-east-1', aws_profile: Optional[str] = None):
        """Initialize Config client and rule definitions"""
        if aws_profile:
            session = boto3.Session(profile_name=aws_profile)
        else:
            session = boto3.Session()
        
        self.config_client = session.client('config', region_name=region)
        self.region = region
        
        # Define GDPR-specific Config Rules
        self.rule_definitions = self._define_gdpr_rules()
    
    def _define_gdpr_rules(self) -> List[ConfigRuleDefinition]:
        """Define all GDPR-related Config Rules"""
        return [
            # Data Encryption Rules
            ConfigRuleDefinition(
                name="gdpr-s3-bucket-server-side-encryption-enabled",
                description="Checks that S3 buckets have server-side encryption enabled for GDPR compliance",
                source_identifier="S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::S3::Bucket"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "Encryption"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-rds-storage-encrypted",
                description="Checks that RDS instances have storage encryption enabled for GDPR compliance",
                source_identifier="RDS_STORAGE_ENCRYPTED",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::RDS::DBInstance"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "Encryption"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-encrypted-volumes",
                description="Checks that EBS volumes are encrypted for GDPR compliance",
                source_identifier="ENCRYPTED_VOLUMES",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::EC2::Volume"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "Encryption"
                }
            ),
            
            # Access Control Rules
            ConfigRuleDefinition(
                name="gdpr-s3-bucket-public-access-prohibited",
                description="Checks that S3 buckets do not allow public access for GDPR data protection",
                source_identifier="S3_BUCKET_PUBLIC_ACCESS_PROHIBITED",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::S3::Bucket"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "AccessControl"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-s3-bucket-ssl-requests-only",
                description="Checks that S3 buckets have policies requiring SSL requests only",
                source_identifier="S3_BUCKET_SSL_REQUESTS_ONLY",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::S3::Bucket"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "AccessControl"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-iam-policy-no-statements-with-admin-access",
                description="Checks that IAM policies do not grant admin access for GDPR least privilege",
                source_identifier="IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::IAM::Policy"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "AccessControl"
                }
            ),
            
            # Audit and Logging Rules
            ConfigRuleDefinition(
                name="gdpr-cloudtrail-enabled",
                description="Checks that CloudTrail is enabled for GDPR accountability requirements",
                source_identifier="CLOUD_TRAIL_ENABLED",
                source_owner="AWS",
                tags={
                    "Compliance": "GDPR",
                    "Principle": "Accountability",
                    "Category": "AuditLogging"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-cloudtrail-log-file-validation-enabled",
                description="Checks that CloudTrail log file validation is enabled for integrity",
                source_identifier="CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED",
                source_owner="AWS",
                tags={
                    "Compliance": "GDPR",
                    "Principle": "Accountability",
                    "Category": "AuditLogging"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-vpc-flow-logs-enabled",
                description="Checks that VPC Flow Logs are enabled for network monitoring",
                source_identifier="VPC_FLOW_LOGS_ENABLED",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::EC2::VPC"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "Accountability",
                    "Category": "AuditLogging"
                }
            ),
            
            # Data Retention Rules
            ConfigRuleDefinition(
                name="gdpr-s3-bucket-lifecycle-configuration-enabled",
                description="Checks that S3 buckets have lifecycle configuration for GDPR data retention",
                source_identifier="S3_BUCKET_LIFECYCLE_CONFIGURATION_ENABLED",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::S3::Bucket"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "StorageLimitation",
                    "Category": "DataRetention"
                }
            ),
            
            # Data Classification Rules
            ConfigRuleDefinition(
                name="gdpr-required-tags",
                description="Checks that resources have required GDPR classification tags",
                source_identifier="REQUIRED_TAGS",
                source_owner="AWS",
                input_parameters={
                    "requiredTagKeys": "DataClassification,Purpose,Owner",
                    "tag1Key": "DataClassification",
                    "tag1Value": "Public,Internal,Confidential,Sensitive"
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "Accountability",
                    "Category": "DataClassification"
                }
            ),
            
            # Security Group Rules
            ConfigRuleDefinition(
                name="gdpr-incoming-ssh-disabled",
                description="Checks that security groups do not allow unrestricted SSH access",
                source_identifier="INCOMING_SSH_DISABLED",
                source_owner="AWS",
                scope={
                    "ComplianceResourceTypes": ["AWS::EC2::SecurityGroup"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "NetworkSecurity"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-restricted-incoming-traffic",
                description="Checks that security groups restrict incoming traffic appropriately",
                source_identifier="RESTRICTED_INCOMING_TRAFFIC",
                source_owner="AWS",
                input_parameters={
                    "blockedPort1": "22",
                    "blockedPort2": "3389",
                    "blockedPort3": "3306",
                    "blockedPort4": "5432"
                },
                scope={
                    "ComplianceResourceTypes": ["AWS::EC2::SecurityGroup"]
                },
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "NetworkSecurity"
                }
            ),
            
            # Root Account Security
            ConfigRuleDefinition(
                name="gdpr-root-access-key-check",
                description="Checks that root access keys do not exist for GDPR security",
                source_identifier="ROOT_ACCESS_KEY_CHECK",
                source_owner="AWS",
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "RootSecurity"
                }
            ),
            
            ConfigRuleDefinition(
                name="gdpr-mfa-enabled-for-iam-console-access",
                description="Checks that MFA is enabled for IAM users with console access",
                source_identifier="MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS",
                source_owner="AWS",
                tags={
                    "Compliance": "GDPR",
                    "Principle": "IntegrityConfidentiality",
                    "Category": "MultiFactorAuth"
                }
            )
        ]
    
    def create_config_rules(self) -> Dict[str, Any]:
        """Create all GDPR Config Rules"""
        results = {
            "created": [],
            "updated": [],
            "failed": [],
            "skipped": []
        }
        
        for rule_def in self.rule_definitions:
            try:
                result = self._create_or_update_rule(rule_def)
                results[result["action"]].append({
                    "rule_name": rule_def.name,
                    "details": result.get("details", "")
                })
            except Exception as e:
                logger.error(f"Failed to create/update rule {rule_def.name}: {str(e)}")
                results["failed"].append({
                    "rule_name": rule_def.name,
                    "error": str(e)
                })
        
        return results
    
    def _create_or_update_rule(self, rule_def: ConfigRuleDefinition) -> Dict[str, str]:
        """Create or update a single Config Rule"""
        try:
            # Check if rule already exists
            existing_rules = self.config_client.describe_config_rules(
                ConfigRuleNames=[rule_def.name]
            )
            
            rule_exists = len(existing_rules.get('ConfigRules', [])) > 0
            
            # Prepare rule configuration
            config_rule = {
                'ConfigRuleName': rule_def.name,
                'Description': rule_def.description,
                'Source': {
                    'Owner': rule_def.source_owner,
                    'SourceIdentifier': rule_def.source_identifier
                }
            }
            
            # Add input parameters if provided
            if rule_def.input_parameters:
                config_rule['InputParameters'] = json.dumps(rule_def.input_parameters)
            
            # Add scope if provided
            if rule_def.scope:
                config_rule['Scope'] = rule_def.scope
            
            if rule_exists:
                # Update existing rule
                self.config_client.put_config_rule(ConfigRule=config_rule)
                action = "updated"
                details = "Rule updated successfully"
            else:
                # Create new rule
                self.config_client.put_config_rule(ConfigRule=config_rule)
                action = "created"
                details = "Rule created successfully"
            
            # Add tags if provided
            if rule_def.tags:
                try:
                    rule_arn = f"arn:aws:config:{self.region}:{self._get_account_id()}:config-rule/{rule_def.name}"
                    self.config_client.tag_resource(
                        ResourceArn=rule_arn,
                        Tags=[{"Key": k, "Value": v} for k, v in rule_def.tags.items()]
                    )
                except Exception as e:
                    logger.warning(f"Failed to add tags to rule {rule_def.name}: {str(e)}")
            
            logger.info(f"Successfully {action} Config Rule: {rule_def.name}")
            return {"action": action, "details": details}
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotDiscoveredException':
                return {"action": "skipped", "details": "Resource type not supported in region"}
            else:
                raise
    
    def _get_account_id(self) -> str:
        """Get AWS account ID"""
        try:
            sts_client = boto3.client('sts')
            return sts_client.get_caller_identity()['Account']
        except Exception:
            return "unknown"
    
    def delete_config_rules(self, rule_names: Optional[List[str]] = None) -> Dict[str, Any]:
        """Delete specified Config Rules or all GDPR rules"""
        if rule_names is None:
            rule_names = [rule.name for rule in self.rule_definitions]
        
        results = {
            "deleted": [],
            "failed": [],
            "not_found": []
        }
        
        for rule_name in rule_names:
            try:
                self.config_client.delete_config_rule(ConfigRuleName=rule_name)
                results["deleted"].append(rule_name)
                logger.info(f"Deleted Config Rule: {rule_name}")
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchConfigRuleException':
                    results["not_found"].append(rule_name)
                    logger.warning(f"Config Rule not found: {rule_name}")
                else:
                    results["failed"].append({"rule_name": rule_name, "error": str(e)})
                    logger.error(f"Failed to delete Config Rule {rule_name}: {str(e)}")
            except Exception as e:
                results["failed"].append({"rule_name": rule_name, "error": str(e)})
                logger.error(f"Failed to delete Config Rule {rule_name}: {str(e)}")
        
        return results
    
    def evaluate_compliance(self) -> Dict[str, Any]:
        """Evaluate compliance status of all GDPR Config Rules"""
        compliance_results = {
            "summary": {
                "total_rules": 0,
                "compliant": 0,
                "non_compliant": 0,
                "insufficient_data": 0,
                "not_applicable": 0
            },
            "rules": []
        }
        
        for rule_def in self.rule_definitions:
            try:
                # Get rule compliance details
                response = self.config_client.get_compliance_details_by_config_rule(
                    ConfigRuleName=rule_def.name
                )
                
                evaluation_results = response.get('EvaluationResults', [])
                
                rule_compliance = {
                    "rule_name": rule_def.name,
                    "description": rule_def.description,
                    "tags": rule_def.tags or {},
                    "total_evaluations": len(evaluation_results),
                    "evaluations": []
                }
                
                compliance_counts = {
                    "COMPLIANT": 0,
                    "NON_COMPLIANT": 0,
                    "INSUFFICIENT_DATA": 0,
                    "NOT_APPLICABLE": 0
                }
                
                for evaluation in evaluation_results:
                    compliance_type = evaluation.get('ComplianceType', 'UNKNOWN')
                    compliance_counts[compliance_type] = compliance_counts.get(compliance_type, 0) + 1
                    
                    rule_compliance["evaluations"].append({
                        "resource_id": evaluation.get('EvaluationResultIdentifier', {}).get('EvaluationResultQualifier', {}).get('ResourceId'),
                        "resource_type": evaluation.get('EvaluationResultIdentifier', {}).get('EvaluationResultQualifier', {}).get('ResourceType'),
                        "compliance_type": compliance_type,
                        "result_recorded_time": evaluation.get('ResultRecordedTime')
                    })
                
                rule_compliance["compliance_summary"] = compliance_counts
                compliance_results["rules"].append(rule_compliance)
                
                # Update overall summary
                compliance_results["summary"]["total_rules"] += 1
                compliance_results["summary"]["compliant"] += compliance_counts.get("COMPLIANT", 0)
                compliance_results["summary"]["non_compliant"] += compliance_counts.get("NON_COMPLIANT", 0)
                compliance_results["summary"]["insufficient_data"] += compliance_counts.get("INSUFFICIENT_DATA", 0)
                compliance_results["summary"]["not_applicable"] += compliance_counts.get("NOT_APPLICABLE", 0)
                
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchConfigRuleException':
                    logger.warning(f"Config Rule not found: {rule_def.name}")
                else:
                    logger.error(f"Failed to get compliance for rule {rule_def.name}: {str(e)}")
            except Exception as e:
                logger.error(f"Failed to evaluate compliance for rule {rule_def.name}: {str(e)}")
        
        return compliance_results
    
    def generate_compliance_report(self) -> Dict[str, Any]:
        """Generate a comprehensive compliance report"""
        compliance_data = self.evaluate_compliance()
        
        # Calculate compliance percentage
        total_evaluations = (compliance_data["summary"]["compliant"] + 
                           compliance_data["summary"]["non_compliant"] + 
                           compliance_data["summary"]["insufficient_data"])
        
        compliance_percentage = 0
        if total_evaluations > 0:
            compliance_percentage = (compliance_data["summary"]["compliant"] / total_evaluations) * 100
        
        # Identify top non-compliance issues
        non_compliant_rules = []
        for rule in compliance_data["rules"]:
            non_compliant_count = rule["compliance_summary"].get("NON_COMPLIANT", 0)
            if non_compliant_count > 0:
                non_compliant_rules.append({
                    "rule_name": rule["rule_name"],
                    "description": rule["description"],
                    "non_compliant_count": non_compliant_count,
                    "category": rule["tags"].get("Category", "Unknown"),
                    "principle": rule["tags"].get("Principle", "Unknown")
                })
        
        # Sort by non-compliance count
        non_compliant_rules.sort(key=lambda x: x["non_compliant_count"], reverse=True)
        
        report = {
            "report_metadata": {
                "generated_at": boto3.Session().client('sts').get_caller_identity().get('Account', 'unknown'),
                "region": self.region,
                "timestamp": str(boto3.Session().client('sts').get_caller_identity().get('UserId', 'unknown'))
            },
            "executive_summary": {
                "overall_compliance_percentage": round(compliance_percentage, 2),
                "total_rules_evaluated": compliance_data["summary"]["total_rules"],
                "total_resource_evaluations": total_evaluations,
                "compliant_resources": compliance_data["summary"]["compliant"],
                "non_compliant_resources": compliance_data["summary"]["non_compliant"],
                "needs_attention": len(non_compliant_rules)
            },
            "compliance_by_principle": self._group_compliance_by_principle(compliance_data),
            "top_non_compliance_issues": non_compliant_rules[:10],
            "detailed_results": compliance_data,
            "recommendations": self._generate_config_recommendations(non_compliant_rules)
        }
        
        return report
    
    def _group_compliance_by_principle(self, compliance_data: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
        """Group compliance results by GDPR principle"""
        principle_compliance = {}
        
        for rule in compliance_data["rules"]:
            principle = rule["tags"].get("Principle", "Unknown")
            if principle not in principle_compliance:
                principle_compliance[principle] = {
                    "compliant": 0,
                    "non_compliant": 0,
                    "insufficient_data": 0,
                    "total_rules": 0
                }
            
            principle_compliance[principle]["compliant"] += rule["compliance_summary"].get("COMPLIANT", 0)
            principle_compliance[principle]["non_compliant"] += rule["compliance_summary"].get("NON_COMPLIANT", 0)
            principle_compliance[principle]["insufficient_data"] += rule["compliance_summary"].get("INSUFFICIENT_DATA", 0)
            principle_compliance[principle]["total_rules"] += 1
        
        return principle_compliance
    
    def _generate_config_recommendations(self, non_compliant_rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Generate recommendations based on Config Rule compliance results"""
        recommendations = []
        
        # Group by category
        category_issues = {}
        for rule in non_compliant_rules:
            category = rule["category"]
            if category not in category_issues:
                category_issues[category] = []
            category_issues[category].append(rule)
        
        # Generate category-specific recommendations
        category_priorities = {
            "Encryption": "CRITICAL",
            "AccessControl": "HIGH",
            "AuditLogging": "HIGH",
            "NetworkSecurity": "MEDIUM",
            "DataClassification": "MEDIUM",
            "DataRetention": "MEDIUM",
            "RootSecurity": "CRITICAL",
            "MultiFactorAuth": "HIGH"
        }
        
        for category, rules in category_issues.items():
            total_non_compliant = sum(rule["non_compliant_count"] for rule in rules)
            priority = category_priorities.get(category, "LOW")
            
            recommendations.append({
                "priority": priority,
                "category": category,
                "description": f"Address {len(rules)} non-compliant rule(s) in {category} affecting {total_non_compliant} resources",
                "affected_rules": [rule["rule_name"] for rule in rules],
                "estimated_effort": self._estimate_remediation_effort(category, total_non_compliant)
            })
        
        # Sort by priority
        priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        recommendations.sort(key=lambda x: priority_order.get(x["priority"], 4))
        
        return recommendations
    
    def _estimate_remediation_effort(self, category: str, resource_count: int) -> str:
        """Estimate effort required for remediation"""
        effort_mapping = {
            "Encryption": "High - Requires careful planning and testing",
            "AccessControl": "Medium - Policy reviews and updates needed",
            "AuditLogging": "Low - Configuration changes only",
            "NetworkSecurity": "Medium - Security group modifications",
            "DataClassification": "Low - Tagging updates",
            "DataRetention": "Medium - Lifecycle policy configuration",
            "RootSecurity": "Low - Account security settings",
            "MultiFactorAuth": "Low - User configuration updates"
        }
        
        base_effort = effort_mapping.get(category, "Medium - Standard remediation")
        
        if resource_count > 50:
            return f"{base_effort} (High volume: {resource_count} resources)"
        elif resource_count > 10:
            return f"{base_effort} (Medium volume: {resource_count} resources)"
        else:
            return f"{base_effort} (Low volume: {resource_count} resources)"

def main():
    """Main function for Config Rules management"""
    import argparse
    
    parser = argparse.ArgumentParser(description='AWS Config Rules for GDPR Compliance')
    parser.add_argument('--action', choices=['create', 'delete', 'evaluate', 'report'], 
                       required=True, help='Action to perform')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--output', help='Output file for reports')
    parser.add_argument('--rules', nargs='+', help='Specific rule names (for delete action)')
    
    args = parser.parse_args()
    
    try:
        config_rules = GDPRConfigRules(region=args.region, aws_profile=args.profile)
        
        if args.action == 'create':
            print("Creating GDPR Config Rules...")
            results = config_rules.create_config_rules()
            
            print(f"Results:")
            print(f"  Created: {len(results['created'])}")
            print(f"  Updated: {len(results['updated'])}")
            print(f"  Failed: {len(results['failed'])}")
            print(f"  Skipped: {len(results['skipped'])}")
            
            if results['failed']:
                print("\nFailed rules:")
                for failed in results['failed']:
                    print(f"  - {failed['rule_name']}: {failed['error']}")
        
        elif args.action == 'delete':
            print("Deleting Config Rules...")
            results = config_rules.delete_config_rules(args.rules)
            
            print(f"Results:")
            print(f"  Deleted: {len(results['deleted'])}")
            print(f"  Failed: {len(results['failed'])}")
            print(f"  Not Found: {len(results['not_found'])}")
        
        elif args.action == 'evaluate':
            print("Evaluating Config Rules compliance...")
            results = config_rules.evaluate_compliance()
            
            summary = results['summary']
            print(f"Compliance Summary:")
            print(f"  Total Rules: {summary['total_rules']}")
            print(f"  Compliant Resources: {summary['compliant']}")
            print(f"  Non-Compliant Resources: {summary['non_compliant']}")
            print(f"  Insufficient Data: {summary['insufficient_data']}")
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(results, f, indent=2, default=str)
                print(f"Detailed results saved to {args.output}")
        
        elif args.action == 'report':
            print("Generating compliance report...")
            report = config_rules.generate_compliance_report()
            
            summary = report['executive_summary']
            print(f"Executive Summary:")
            print(f"  Overall Compliance: {summary['overall_compliance_percentage']:.1f}%")
            print(f"  Total Resources Evaluated: {summary['total_resource_evaluations']}")
            print(f"  Non-Compliant Resources: {summary['non_compliant_resources']}")
            print(f"  Issues Needing Attention: {summary['needs_attention']}")
            
            if args.output:
                with open(args.output, 'w') as f:
                    json.dump(report, f, indent=2, default=str)
                print(f"Full report saved to {args.output}")
            else:
                print(f"\nTop Non-Compliance Issues:")
                for issue in report['top_non_compliance_issues'][:5]:
                    print(f"  - {issue['rule_name']}: {issue['non_compliant_count']} resources")
    
    except Exception as e:
        logger.error(f"Operation failed: {str(e)}")
        return 1
    
    return 0

if __name__ == '__main__':
    exit(main())
