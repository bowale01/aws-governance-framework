"""
AWS Governance Framework - GDPR Compliance Assessment Module

This module provides comprehensive GDPR compliance assessment capabilities
for AWS infrastructure and data processing activities.
"""

import json
import logging
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, asdict
from datetime import datetime, timezone, timedelta
from enum import Enum
import boto3
from botocore.exceptions import ClientError
import concurrent.futures

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class GDPRPrinciple(Enum):
    """GDPR Data Protection Principles"""
    LAWFULNESS = "lawfulness_fairness_transparency"
    PURPOSE_LIMITATION = "purpose_limitation"
    DATA_MINIMISATION = "data_minimisation"
    ACCURACY = "accuracy"
    STORAGE_LIMITATION = "storage_limitation"
    INTEGRITY_CONFIDENTIALITY = "integrity_confidentiality"
    ACCOUNTABILITY = "accountability"

class ComplianceStatus(Enum):
    """Compliance assessment status levels"""
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIALLY_COMPLIANT = "partially_compliant"
    NOT_ASSESSED = "not_assessed"

@dataclass
class ComplianceCheck:
    """Represents a single compliance check result"""
    check_id: str
    check_name: str
    description: str
    gdpr_principle: GDPRPrinciple
    status: ComplianceStatus
    resource_arn: str
    findings: List[str]
    recommendations: List[str]
    risk_level: str
    assessed_at: datetime

@dataclass
class GDPRAssessmentReport:
    """Complete GDPR assessment report"""
    account_id: str
    region: str
    assessment_timestamp: datetime
    overall_compliance_score: float
    principle_scores: Dict[str, float]
    total_checks: int
    compliant_checks: int
    non_compliant_checks: int
    checks: List[ComplianceCheck]
    recommendations: List[Dict[str, Any]]
    next_assessment_date: datetime

class GDPRComplianceAssessment:
    """Main class for GDPR compliance assessment"""
    
    def __init__(self, aws_profile: Optional[str] = None, region: str = 'us-east-1'):
        """Initialize AWS clients for compliance assessment"""
        try:
            if aws_profile:
                session = boto3.Session(profile_name=aws_profile)
            else:
                session = boto3.Session()
            
            self.s3_client = session.client('s3', region_name=region)
            self.rds_client = session.client('rds', region_name=region)
            self.iam_client = session.client('iam', region_name=region)
            self.config_client = session.client('config', region_name=region)
            self.cloudtrail_client = session.client('cloudtrail', region_name=region)
            self.kms_client = session.client('kms', region_name=region)
            self.sts_client = session.client('sts', region_name=region)
            self.lambda_client = session.client('lambda', region_name=region)
            self.logs_client = session.client('logs', region_name=region)
            
            self.region = region
            self.account_id = self._get_account_id()
            self.compliance_checks: List[ComplianceCheck] = []
            
            logger.info(f"Initialized GDPR Compliance Assessment for account {self.account_id}")
            
        except Exception as e:
            logger.error(f"Failed to initialize GDPR assessment: {str(e)}")
            raise
    
    def _get_account_id(self) -> str:
        """Get the current AWS account ID"""
        try:
            response = self.sts_client.get_caller_identity()
            return response['Account']
        except Exception as e:
            logger.error(f"Failed to get account ID: {str(e)}")
            return "unknown"
    
    def assess_data_encryption(self) -> List[ComplianceCheck]:
        """Assess encryption compliance for data at rest and in transit"""
        logger.info("Assessing data encryption compliance...")
        encryption_checks = []
        
        # Check S3 bucket encryption
        encryption_checks.extend(self._check_s3_encryption())
        
        # Check RDS encryption
        encryption_checks.extend(self._check_rds_encryption())
        
        # Check EBS encryption
        encryption_checks.extend(self._check_ebs_encryption())
        
        return encryption_checks
    
    def _check_s3_encryption(self) -> List[ComplianceCheck]:
        """Check S3 bucket encryption compliance"""
        checks = []
        
        try:
            response = self.s3_client.list_buckets()
            buckets = response.get('Buckets', [])
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                bucket_arn = f"arn:aws:s3:::{bucket_name}"
                
                try:
                    # Check bucket encryption configuration
                    encryption_response = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
                    rules = encryption_response.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
                    
                    if rules:
                        sse_algorithm = rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm')
                        
                        if sse_algorithm in ['aws:kms', 'AES256']:
                            status = ComplianceStatus.COMPLIANT
                            findings = [f"Bucket encrypted with {sse_algorithm}"]
                            recommendations = []
                            risk_level = "LOW"
                        else:
                            status = ComplianceStatus.NON_COMPLIANT
                            findings = [f"Unknown encryption algorithm: {sse_algorithm}"]
                            recommendations = ["Enable proper S3 bucket encryption"]
                            risk_level = "HIGH"
                    else:
                        status = ComplianceStatus.NON_COMPLIANT
                        findings = ["No server-side encryption configured"]
                        recommendations = ["Enable S3 bucket encryption with KMS or AES256"]
                        risk_level = "HIGH"
                        
                except ClientError as e:
                    if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                        status = ComplianceStatus.NON_COMPLIANT
                        findings = ["No server-side encryption configured"]
                        recommendations = ["Enable S3 bucket encryption with KMS or AES256"]
                        risk_level = "HIGH"
                    else:
                        status = ComplianceStatus.NOT_ASSESSED
                        findings = [f"Could not assess encryption: {str(e)}"]
                        recommendations = ["Review bucket permissions and retry assessment"]
                        risk_level = "MEDIUM"
                
                check = ComplianceCheck(
                    check_id=f"s3-encryption-{bucket_name}",
                    check_name="S3 Bucket Encryption",
                    description="Verify that S3 buckets have server-side encryption enabled",
                    gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
                    status=status,
                    resource_arn=bucket_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess S3 encryption: {str(e)}")
        
        return checks
    
    def _check_rds_encryption(self) -> List[ComplianceCheck]:
        """Check RDS instance encryption compliance"""
        checks = []
        
        try:
            response = self.rds_client.describe_db_instances()
            instances = response.get('DBInstances', [])
            
            for instance in instances:
                db_instance_id = instance['DBInstanceIdentifier']
                instance_arn = instance['DBInstanceArn']
                storage_encrypted = instance.get('StorageEncrypted', False)
                
                if storage_encrypted:
                    status = ComplianceStatus.COMPLIANT
                    findings = ["RDS instance has storage encryption enabled"]
                    recommendations = []
                    risk_level = "LOW"
                else:
                    status = ComplianceStatus.NON_COMPLIANT
                    findings = ["RDS instance storage is not encrypted"]
                    recommendations = [
                        "Enable storage encryption for RDS instance",
                        "Consider migrating to encrypted instance if data is sensitive"
                    ]
                    risk_level = "HIGH"
                
                check = ComplianceCheck(
                    check_id=f"rds-encryption-{db_instance_id}",
                    check_name="RDS Storage Encryption",
                    description="Verify that RDS instances have storage encryption enabled",
                    gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
                    status=status,
                    resource_arn=instance_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess RDS encryption: {str(e)}")
        
        return checks
    
    def _check_ebs_encryption(self) -> List[ComplianceCheck]:
        """Check EBS volume encryption compliance"""
        checks = []
        
        try:
            ec2_client = boto3.client('ec2', region_name=self.region)
            response = ec2_client.describe_volumes()
            volumes = response.get('Volumes', [])
            
            for volume in volumes:
                volume_id = volume['VolumeId']
                volume_arn = f"arn:aws:ec2:{self.region}:{self.account_id}:volume/{volume_id}"
                encrypted = volume.get('Encrypted', False)
                
                if encrypted:
                    status = ComplianceStatus.COMPLIANT
                    findings = ["EBS volume is encrypted"]
                    recommendations = []
                    risk_level = "LOW"
                else:
                    status = ComplianceStatus.NON_COMPLIANT
                    findings = ["EBS volume is not encrypted"]
                    recommendations = [
                        "Enable encryption for EBS volumes",
                        "Consider using encrypted snapshots for migration"
                    ]
                    risk_level = "HIGH"
                
                check = ComplianceCheck(
                    check_id=f"ebs-encryption-{volume_id}",
                    check_name="EBS Volume Encryption",
                    description="Verify that EBS volumes are encrypted",
                    gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
                    status=status,
                    resource_arn=volume_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess EBS encryption: {str(e)}")
        
        return checks
    
    def assess_access_controls(self) -> List[ComplianceCheck]:
        """Assess access control compliance"""
        logger.info("Assessing access control compliance...")
        access_checks = []
        
        # Check IAM policies and roles
        access_checks.extend(self._check_iam_compliance())
        
        # Check S3 bucket policies
        access_checks.extend(self._check_s3_access_controls())
        
        # Check root account usage
        access_checks.extend(self._check_root_account_usage())
        
        return access_checks
    
    def _check_iam_compliance(self) -> List[ComplianceCheck]:
        """Check IAM compliance for access controls"""
        checks = []
        
        try:
            # Check for overly permissive policies
            response = self.iam_client.list_policies(Scope='Local')
            policies = response.get('Policies', [])
            
            for policy in policies:
                policy_arn = policy['Arn']
                policy_name = policy['PolicyName']
                
                # Get policy document
                version_response = self.iam_client.get_policy_version(
                    PolicyArn=policy_arn,
                    VersionId=policy['DefaultVersionId']
                )
                
                policy_document = version_response['PolicyVersion']['Document']
                
                # Check for overly broad permissions
                findings = []
                recommendations = []
                risk_level = "LOW"
                
                for statement in policy_document.get('Statement', []):
                    if isinstance(statement.get('Action'), str):
                        actions = [statement['Action']]
                    else:
                        actions = statement.get('Action', [])
                    
                    # Check for wildcard permissions
                    if '*' in actions or any('*' in action for action in actions):
                        findings.append("Policy contains wildcard (*) permissions")
                        recommendations.append("Review and minimize wildcard permissions")
                        risk_level = "HIGH"
                    
                    # Check for admin access
                    if any('AdministratorAccess' in str(action) for action in actions):
                        findings.append("Policy grants administrator access")
                        recommendations.append("Review if administrator access is necessary")
                        risk_level = "MEDIUM"
                
                if not findings:
                    status = ComplianceStatus.COMPLIANT
                    findings = ["Policy follows least privilege principle"]
                else:
                    status = ComplianceStatus.NON_COMPLIANT
                
                check = ComplianceCheck(
                    check_id=f"iam-policy-{policy_name}",
                    check_name="IAM Policy Least Privilege",
                    description="Verify IAM policies follow least privilege principle",
                    gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
                    status=status,
                    resource_arn=policy_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess IAM compliance: {str(e)}")
        
        return checks
    
    def _check_s3_access_controls(self) -> List[ComplianceCheck]:
        """Check S3 bucket access control compliance"""
        checks = []
        
        try:
            response = self.s3_client.list_buckets()
            buckets = response.get('Buckets', [])
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                bucket_arn = f"arn:aws:s3:::{bucket_name}"
                
                findings = []
                recommendations = []
                risk_level = "LOW"
                
                # Check public access block configuration
                try:
                    pab_response = self.s3_client.get_public_access_block(Bucket=bucket_name)
                    config = pab_response.get('PublicAccessBlockConfiguration', {})
                    
                    if not (config.get('BlockPublicAcls') and 
                           config.get('BlockPublicPolicy') and 
                           config.get('IgnorePublicAcls') and 
                           config.get('RestrictPublicBuckets')):
                        findings.append("Public access block not fully configured")
                        recommendations.append("Enable all public access block settings")
                        risk_level = "HIGH"
                    else:
                        findings.append("Public access block properly configured")
                        
                except ClientError:
                    findings.append("No public access block configuration found")
                    recommendations.append("Configure public access block settings")
                    risk_level = "HIGH"
                
                # Check bucket policy for public access
                try:
                    policy_response = self.s3_client.get_bucket_policy(Bucket=bucket_name)
                    policy = json.loads(policy_response['Policy'])
                    
                    for statement in policy.get('Statement', []):
                        principal = statement.get('Principal')
                        if principal == '*' or (isinstance(principal, dict) and 
                                              principal.get('AWS') == '*'):
                            findings.append("Bucket policy allows public access")
                            recommendations.append("Review and restrict bucket policy")
                            risk_level = "CRITICAL"
                            
                except ClientError:
                    # No bucket policy is generally good for security
                    pass
                
                if risk_level in ["HIGH", "CRITICAL"]:
                    status = ComplianceStatus.NON_COMPLIANT
                elif findings and any("properly configured" in finding for finding in findings):
                    status = ComplianceStatus.COMPLIANT
                else:
                    status = ComplianceStatus.PARTIALLY_COMPLIANT
                
                check = ComplianceCheck(
                    check_id=f"s3-access-{bucket_name}",
                    check_name="S3 Bucket Access Controls",
                    description="Verify S3 buckets have proper access controls",
                    gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
                    status=status,
                    resource_arn=bucket_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess S3 access controls: {str(e)}")
        
        return checks
    
    def _check_root_account_usage(self) -> List[ComplianceCheck]:
        """Check root account usage compliance"""
        checks = []
        
        try:
            # Check CloudTrail logs for root account usage in the last 90 days
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(days=90)
            
            response = self.cloudtrail_client.lookup_events(
                LookupAttributes=[
                    {
                        'AttributeKey': 'Username',
                        'AttributeValue': 'root'
                    }
                ],
                StartTime=start_time,
                EndTime=end_time,
                MaxItems=10
            )
            
            events = response.get('Events', [])
            account_arn = f"arn:aws:iam::{self.account_id}:root"
            
            if events:
                status = ComplianceStatus.NON_COMPLIANT
                findings = [f"Found {len(events)} root account activities in the last 90 days"]
                recommendations = [
                    "Avoid using root account for daily operations",
                    "Create IAM users with appropriate permissions",
                    "Enable MFA for root account"
                ]
                risk_level = "HIGH"
            else:
                status = ComplianceStatus.COMPLIANT
                findings = ["No root account usage detected in the last 90 days"]
                recommendations = ["Continue avoiding root account usage"]
                risk_level = "LOW"
            
            check = ComplianceCheck(
                check_id="root-account-usage",
                check_name="Root Account Usage",
                description="Verify root account is not used for regular operations",
                gdpr_principle=GDPRPrinciple.ACCOUNTABILITY,
                status=status,
                resource_arn=account_arn,
                findings=findings,
                recommendations=recommendations,
                risk_level=risk_level,
                assessed_at=datetime.now(timezone.utc)
            )
            
            checks.append(check)
            
        except Exception as e:
            logger.error(f"Failed to check root account usage: {str(e)}")
        
        return checks
    
    def assess_audit_logging(self) -> List[ComplianceCheck]:
        """Assess audit logging and monitoring compliance"""
        logger.info("Assessing audit logging compliance...")
        audit_checks = []
        
        # Check CloudTrail configuration
        audit_checks.extend(self._check_cloudtrail_compliance())
        
        # Check VPC Flow Logs
        audit_checks.extend(self._check_vpc_flow_logs())
        
        return audit_checks
    
    def _check_cloudtrail_compliance(self) -> List[ComplianceCheck]:
        """Check CloudTrail compliance for audit logging"""
        checks = []
        
        try:
            response = self.cloudtrail_client.describe_trails()
            trails = response.get('trailList', [])
            
            if not trails:
                check = ComplianceCheck(
                    check_id="cloudtrail-missing",
                    check_name="CloudTrail Configuration",
                    description="Verify CloudTrail is enabled for audit logging",
                    gdpr_principle=GDPRPrinciple.ACCOUNTABILITY,
                    status=ComplianceStatus.NON_COMPLIANT,
                    resource_arn=f"arn:aws:cloudtrail:{self.region}:{self.account_id}:trail/none",
                    findings=["No CloudTrail found"],
                    recommendations=["Enable CloudTrail for audit logging"],
                    risk_level="CRITICAL",
                    assessed_at=datetime.now(timezone.utc)
                )
                checks.append(check)
                return checks
            
            for trail in trails:
                trail_name = trail['Name']
                trail_arn = trail['TrailARN']
                
                findings = []
                recommendations = []
                risk_level = "LOW"
                
                # Check if trail is multi-region
                if trail.get('IsMultiRegionTrail', False):
                    findings.append("Trail is configured for multi-region")
                else:
                    findings.append("Trail is not multi-region")
                    recommendations.append("Enable multi-region trail")
                    risk_level = "MEDIUM"
                
                # Check if logging is enabled
                status_response = self.cloudtrail_client.get_trail_status(Name=trail_name)
                if status_response.get('IsLogging', False):
                    findings.append("Trail logging is enabled")
                else:
                    findings.append("Trail logging is disabled")
                    recommendations.append("Enable trail logging")
                    risk_level = "HIGH"
                
                # Check log file validation
                if trail.get('LogFileValidationEnabled', False):
                    findings.append("Log file validation is enabled")
                else:
                    findings.append("Log file validation is disabled")
                    recommendations.append("Enable log file validation")
                    risk_level = "MEDIUM"
                
                # Check encryption
                if trail.get('KMSKeyId'):
                    findings.append("Trail logs are encrypted")
                else:
                    findings.append("Trail logs are not encrypted")
                    recommendations.append("Enable KMS encryption for trail logs")
                    risk_level = "HIGH"
                
                if risk_level == "LOW":
                    status = ComplianceStatus.COMPLIANT
                elif risk_level in ["MEDIUM"]:
                    status = ComplianceStatus.PARTIALLY_COMPLIANT
                else:
                    status = ComplianceStatus.NON_COMPLIANT
                
                check = ComplianceCheck(
                    check_id=f"cloudtrail-{trail_name}",
                    check_name="CloudTrail Configuration",
                    description="Verify CloudTrail is properly configured for audit logging",
                    gdpr_principle=GDPRPrinciple.ACCOUNTABILITY,
                    status=status,
                    resource_arn=trail_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess CloudTrail compliance: {str(e)}")
        
        return checks
    
    def _check_vpc_flow_logs(self) -> List[ComplianceCheck]:
        """Check VPC Flow Logs compliance"""
        checks = []
        
        try:
            ec2_client = boto3.client('ec2', region_name=self.region)
            
            # Get all VPCs
            vpcs_response = ec2_client.describe_vpcs()
            vpcs = vpcs_response.get('Vpcs', [])
            
            # Get all flow logs
            flow_logs_response = ec2_client.describe_flow_logs()
            flow_logs = flow_logs_response.get('FlowLogs', [])
            
            # Create mapping of VPC to flow logs
            vpc_flow_logs = {}
            for flow_log in flow_logs:
                if flow_log.get('ResourceType') == 'VPC':
                    vpc_id = flow_log.get('ResourceId')
                    if vpc_id not in vpc_flow_logs:
                        vpc_flow_logs[vpc_id] = []
                    vpc_flow_logs[vpc_id].append(flow_log)
            
            for vpc in vpcs:
                vpc_id = vpc['VpcId']
                vpc_arn = f"arn:aws:ec2:{self.region}:{self.account_id}:vpc/{vpc_id}"
                
                if vpc_id in vpc_flow_logs:
                    active_flow_logs = [fl for fl in vpc_flow_logs[vpc_id] 
                                      if fl.get('FlowLogStatus') == 'ACTIVE']
                    
                    if active_flow_logs:
                        status = ComplianceStatus.COMPLIANT
                        findings = [f"VPC has {len(active_flow_logs)} active flow log(s)"]
                        recommendations = []
                        risk_level = "LOW"
                    else:
                        status = ComplianceStatus.NON_COMPLIANT
                        findings = ["VPC has flow logs but none are active"]
                        recommendations = ["Activate VPC flow logs"]
                        risk_level = "MEDIUM"
                else:
                    status = ComplianceStatus.NON_COMPLIANT
                    findings = ["VPC has no flow logs configured"]
                    recommendations = ["Configure VPC flow logs for network monitoring"]
                    risk_level = "MEDIUM"
                
                check = ComplianceCheck(
                    check_id=f"vpc-flow-logs-{vpc_id}",
                    check_name="VPC Flow Logs",
                    description="Verify VPC Flow Logs are enabled for network monitoring",
                    gdpr_principle=GDPRPrinciple.ACCOUNTABILITY,
                    status=status,
                    resource_arn=vpc_arn,
                    findings=findings,
                    recommendations=recommendations,
                    risk_level=risk_level,
                    assessed_at=datetime.now(timezone.utc)
                )
                
                checks.append(check)
                
        except Exception as e:
            logger.error(f"Failed to assess VPC Flow Logs: {str(e)}")
        
        return checks
    
    def run_full_assessment(self) -> GDPRAssessmentReport:
        """Run complete GDPR compliance assessment"""
        logger.info("Starting full GDPR compliance assessment...")
        
        # Clear previous checks
        self.compliance_checks = []
        
        # Run all assessment categories
        self.compliance_checks.extend(self.assess_data_encryption())
        self.compliance_checks.extend(self.assess_access_controls())
        self.compliance_checks.extend(self.assess_audit_logging())
        
        # Calculate compliance scores
        total_checks = len(self.compliance_checks)
        compliant_checks = len([c for c in self.compliance_checks if c.status == ComplianceStatus.COMPLIANT])
        non_compliant_checks = len([c for c in self.compliance_checks if c.status == ComplianceStatus.NON_COMPLIANT])
        
        overall_score = (compliant_checks / total_checks * 100) if total_checks > 0 else 0
        
        # Calculate principle scores
        principle_scores = {}
        for principle in GDPRPrinciple:
            principle_checks = [c for c in self.compliance_checks if c.gdpr_principle == principle]
            if principle_checks:
                compliant_principle_checks = len([c for c in principle_checks if c.status == ComplianceStatus.COMPLIANT])
                principle_scores[principle.value] = (compliant_principle_checks / len(principle_checks) * 100)
            else:
                principle_scores[principle.value] = 0
        
        # Generate recommendations
        recommendations = self._generate_assessment_recommendations()
        
        # Create assessment report
        report = GDPRAssessmentReport(
            account_id=self.account_id,
            region=self.region,
            assessment_timestamp=datetime.now(timezone.utc),
            overall_compliance_score=overall_score,
            principle_scores=principle_scores,
            total_checks=total_checks,
            compliant_checks=compliant_checks,
            non_compliant_checks=non_compliant_checks,
            checks=self.compliance_checks,
            recommendations=recommendations,
            next_assessment_date=datetime.now(timezone.utc) + timedelta(days=90)
        )
        
        logger.info(f"GDPR assessment completed. Overall compliance score: {overall_score:.1f}%")
        
        return report
    
    def _generate_assessment_recommendations(self) -> List[Dict[str, Any]]:
        """Generate prioritized recommendations based on assessment results"""
        recommendations = []
        
        # Group issues by risk level
        critical_issues = [c for c in self.compliance_checks if c.risk_level == "CRITICAL"]
        high_issues = [c for c in self.compliance_checks if c.risk_level == "HIGH"]
        medium_issues = [c for c in self.compliance_checks if c.risk_level == "MEDIUM"]
        
        if critical_issues:
            recommendations.append({
                'priority': 'CRITICAL',
                'category': 'Immediate Action Required',
                'description': f'Found {len(critical_issues)} critical compliance issues',
                'items': [f"{c.check_name}: {c.findings[0] if c.findings else 'Issue detected'}" 
                         for c in critical_issues[:5]],
                'timeline': 'Immediate (within 24 hours)'
            })
        
        if high_issues:
            recommendations.append({
                'priority': 'HIGH',
                'category': 'Security Controls',
                'description': f'Found {len(high_issues)} high-risk compliance issues',
                'items': [f"{c.check_name}: {c.recommendations[0] if c.recommendations else 'Needs attention'}" 
                         for c in high_issues[:5]],
                'timeline': 'Within 1 week'
            })
        
        if medium_issues:
            recommendations.append({
                'priority': 'MEDIUM',
                'category': 'Process Improvements',
                'description': f'Found {len(medium_issues)} medium-risk compliance issues',
                'items': [f"{c.check_name}: {c.recommendations[0] if c.recommendations else 'Consider improvement'}" 
                         for c in medium_issues[:5]],
                'timeline': 'Within 1 month'
            })
        
        return recommendations

def main():
    """Main function for running GDPR compliance assessment"""
    import argparse
    
    parser = argparse.ArgumentParser(description='AWS GDPR Compliance Assessment')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--output', default='gdpr_assessment_report.json', help='Output file for report')
    parser.add_argument('--format', choices=['json', 'summary'], default='json', 
                       help='Output format')
    
    args = parser.parse_args()
    
    try:
        # Initialize assessment
        assessment = GDPRComplianceAssessment(aws_profile=args.profile, region=args.region)
        
        # Run full assessment
        report = assessment.run_full_assessment()
        
        if args.format == 'json':
            # Save detailed report
            with open(args.output, 'w') as f:
                json.dump(asdict(report), f, indent=2, default=str)
            print(f"GDPR assessment completed. Report saved to {args.output}")
        
        # Print summary
        print(f"\nGDPR Compliance Assessment Summary")
        print(f"=" * 50)
        print(f"Account ID: {report.account_id}")
        print(f"Region: {report.region}")
        print(f"Assessment Date: {report.assessment_timestamp}")
        print(f"Overall Compliance Score: {report.overall_compliance_score:.1f}%")
        print(f"Total Checks: {report.total_checks}")
        print(f"Compliant: {report.compliant_checks}")
        print(f"Non-Compliant: {report.non_compliant_checks}")
        
        print(f"\nPrinciple Scores:")
        for principle, score in report.principle_scores.items():
            print(f"  {principle.replace('_', ' ').title()}: {score:.1f}%")
        
        if report.recommendations:
            print(f"\nTop Recommendations:")
            for i, rec in enumerate(report.recommendations[:3], 1):
                print(f"  {i}. {rec['priority']}: {rec['description']}")
        
        print(f"\nNext Assessment: {report.next_assessment_date.strftime('%Y-%m-%d')}")
        
    except Exception as e:
        logger.error(f"GDPR assessment failed: {str(e)}")
        return 1
    
    return 0

if __name__ == '__main__':
    exit(main())
