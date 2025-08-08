"""
AWS Governance Framework - Data Discovery Module

This module provides automated data discovery and classification capabilities
for GDPR compliance across AWS services.
"""

import json
import re
import logging
from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
import concurrent.futures
from threading import Lock

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@dataclass
class DataAsset:
    """Represents a discovered data asset with classification information."""
    resource_arn: str
    resource_type: str
    location: str
    data_classification: str
    contains_pii: bool
    pii_types: List[str]
    encryption_status: str
    access_level: str
    last_accessed: Optional[datetime]
    retention_period: Optional[int]
    tags: Dict[str, str]
    compliance_status: str
    discovered_at: datetime

class PIIDetector:
    """Detects Personally Identifiable Information (PII) in data."""
    
    # PII Detection Patterns
    PII_PATTERNS = {
        'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        'phone': r'(\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}',
        'ssn': r'\b\d{3}-?\d{2}-?\d{4}\b',
        'credit_card': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
        'passport': r'\b[A-Z]{1,2}\d{6,9}\b',
        'ip_address': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
        'date_of_birth': r'\b\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}\b'
    }
    
    def __init__(self):
        self.compiled_patterns = {
            name: re.compile(pattern, re.IGNORECASE)
            for name, pattern in self.PII_PATTERNS.items()
        }
    
    def detect_pii(self, text: str) -> List[str]:
        """Detect PII types in the given text."""
        if not text:
            return []
        
        detected_types = []
        for pii_type, pattern in self.compiled_patterns.items():
            if pattern.search(text):
                detected_types.append(pii_type)
        
        return detected_types
    
    def is_sensitive_field(self, field_name: str) -> bool:
        """Check if a field name suggests sensitive data."""
        sensitive_keywords = {
            'password', 'passwd', 'secret', 'key', 'token',
            'ssn', 'social', 'credit', 'card', 'phone', 'email',
            'address', 'name', 'birth', 'age', 'gender',
            'salary', 'income', 'medical', 'health'
        }
        
        field_lower = field_name.lower()
        return any(keyword in field_lower for keyword in sensitive_keywords)

class AWSDataDiscovery:
    """Main class for AWS data discovery and classification."""
    
    def __init__(self, aws_profile: Optional[str] = None, region: str = 'us-east-1'):
        """Initialize AWS clients and data discovery components."""
        try:
            if aws_profile:
                session = boto3.Session(profile_name=aws_profile)
            else:
                session = boto3.Session()
            
            self.s3_client = session.client('s3', region_name=region)
            self.rds_client = session.client('rds', region_name=region)
            self.dynamodb_client = session.client('dynamodb', region_name=region)
            self.lambda_client = session.client('lambda', region_name=region)
            self.sts_client = session.client('sts', region_name=region)
            self.cloudtrail_client = session.client('cloudtrail', region_name=region)
            self.config_client = session.client('config', region_name=region)
            
            self.region = region
            self.account_id = self._get_account_id()
            self.pii_detector = PIIDetector()
            self.discovered_assets: List[DataAsset] = []
            self._lock = Lock()
            
            logger.info(f"Initialized AWS Data Discovery for account {self.account_id} in region {region}")
            
        except NoCredentialsError:
            logger.error("AWS credentials not found. Please configure your credentials.")
            raise
        except Exception as e:
            logger.error(f"Failed to initialize AWS clients: {str(e)}")
            raise
    
    def _get_account_id(self) -> str:
        """Get the current AWS account ID."""
        try:
            response = self.sts_client.get_caller_identity()
            return response['Account']
        except Exception as e:
            logger.error(f"Failed to get account ID: {str(e)}")
            return "unknown"
    
    def _add_discovered_asset(self, asset: DataAsset) -> None:
        """Thread-safe method to add discovered asset."""
        with self._lock:
            self.discovered_assets.append(asset)
    
    def discover_s3_data(self) -> List[DataAsset]:
        """Discover and classify data in S3 buckets."""
        logger.info("Starting S3 data discovery...")
        s3_assets = []
        
        try:
            # List all S3 buckets
            response = self.s3_client.list_buckets()
            buckets = response.get('Buckets', [])
            
            logger.info(f"Found {len(buckets)} S3 buckets to analyze")
            
            # Use thread pool for parallel processing
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                future_to_bucket = {
                    executor.submit(self._analyze_s3_bucket, bucket['Name']): bucket['Name']
                    for bucket in buckets
                }
                
                for future in concurrent.futures.as_completed(future_to_bucket):
                    bucket_name = future_to_bucket[future]
                    try:
                        bucket_assets = future.result()
                        s3_assets.extend(bucket_assets)
                    except Exception as e:
                        logger.error(f"Failed to analyze S3 bucket {bucket_name}: {str(e)}")
            
            logger.info(f"Completed S3 data discovery. Found {len(s3_assets)} data assets.")
            return s3_assets
            
        except Exception as e:
            logger.error(f"S3 data discovery failed: {str(e)}")
            return []
    
    def _analyze_s3_bucket(self, bucket_name: str) -> List[DataAsset]:
        """Analyze a single S3 bucket for data classification."""
        bucket_assets = []
        
        try:
            # Get bucket location
            location_response = self.s3_client.get_bucket_location(Bucket=bucket_name)
            location = location_response.get('LocationConstraint') or 'us-east-1'
            
            # Get bucket tags
            try:
                tags_response = self.s3_client.get_bucket_tagging(Bucket=bucket_name)
                tags = {tag['Key']: tag['Value'] for tag in tags_response.get('TagSet', [])}
            except ClientError:
                tags = {}
            
            # Check bucket encryption
            encryption_status = self._check_s3_bucket_encryption(bucket_name)
            
            # Check public access
            access_level = self._check_s3_bucket_access(bucket_name)
            
            # Sample objects for content analysis
            pii_types = self._sample_s3_objects_for_pii(bucket_name)
            
            # Determine data classification
            data_classification = self._classify_s3_bucket_data(bucket_name, tags, pii_types)
            
            # Create data asset
            asset = DataAsset(
                resource_arn=f"arn:aws:s3:::{bucket_name}",
                resource_type="S3_BUCKET",
                location=location,
                data_classification=data_classification,
                contains_pii=bool(pii_types),
                pii_types=pii_types,
                encryption_status=encryption_status,
                access_level=access_level,
                last_accessed=None,  # Would need CloudTrail analysis
                retention_period=self._get_s3_retention_period(bucket_name),
                tags=tags,
                compliance_status=self._assess_compliance_status(data_classification, encryption_status, access_level),
                discovered_at=datetime.now(timezone.utc)
            )
            
            bucket_assets.append(asset)
            self._add_discovered_asset(asset)
            
            logger.debug(f"Analyzed S3 bucket: {bucket_name}")
            
        except Exception as e:
            logger.error(f"Failed to analyze S3 bucket {bucket_name}: {str(e)}")
        
        return bucket_assets
    
    def _check_s3_bucket_encryption(self, bucket_name: str) -> str:
        """Check the encryption status of an S3 bucket."""
        try:
            response = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            rules = response.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])
            
            if rules:
                sse_algorithm = rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm')
                if sse_algorithm == 'aws:kms':
                    return 'KMS_ENCRYPTED'
                elif sse_algorithm == 'AES256':
                    return 'S3_ENCRYPTED'
            
            return 'NOT_ENCRYPTED'
            
        except ClientError as e:
            if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                return 'NOT_ENCRYPTED'
            else:
                logger.warning(f"Could not check encryption for bucket {bucket_name}: {str(e)}")
                return 'UNKNOWN'
    
    def _check_s3_bucket_access(self, bucket_name: str) -> str:
        """Check the public access configuration of an S3 bucket."""
        try:
            # Check public access block configuration
            response = self.s3_client.get_public_access_block(Bucket=bucket_name)
            config = response.get('PublicAccessBlockConfiguration', {})
            
            if (config.get('BlockPublicAcls') and 
                config.get('BlockPublicPolicy') and 
                config.get('IgnorePublicAcls') and 
                config.get('RestrictPublicBuckets')):
                return 'PRIVATE'
            else:
                return 'PUBLIC_ACCESS_POSSIBLE'
                
        except ClientError:
            # If no public access block is configured, check bucket policy
            try:
                self.s3_client.get_bucket_policy(Bucket=bucket_name)
                return 'POLICY_CONFIGURED'
            except ClientError:
                return 'UNKNOWN'
    
    def _sample_s3_objects_for_pii(self, bucket_name: str, sample_size: int = 10) -> List[str]:
        """Sample S3 objects to detect PII content."""
        detected_pii_types = set()
        
        try:
            # List objects (limited sample)
            response = self.s3_client.list_objects_v2(
                Bucket=bucket_name,
                MaxKeys=sample_size
            )
            
            objects = response.get('Contents', [])
            
            for obj in objects[:sample_size]:
                key = obj['Key']
                
                # Check if filename suggests PII
                if self.pii_detector.is_sensitive_field(key):
                    detected_pii_types.add('filename_suggests_pii')
                
                # For small text files, sample content
                if (obj['Size'] < 1024 * 1024 and  # Less than 1MB
                    any(key.lower().endswith(ext) for ext in ['.txt', '.csv', '.json', '.log'])):
                    
                    try:
                        content_response = self.s3_client.get_object(
                            Bucket=bucket_name,
                            Key=key,
                            Range='bytes=0-1023'  # First 1KB only
                        )
                        
                        content = content_response['Body'].read().decode('utf-8', errors='ignore')
                        pii_in_content = self.pii_detector.detect_pii(content)
                        detected_pii_types.update(pii_in_content)
                        
                    except Exception as e:
                        logger.debug(f"Could not sample content from {bucket_name}/{key}: {str(e)}")
            
        except Exception as e:
            logger.warning(f"Could not sample objects from bucket {bucket_name}: {str(e)}")
        
        return list(detected_pii_types)
    
    def _classify_s3_bucket_data(self, bucket_name: str, tags: Dict[str, str], pii_types: List[str]) -> str:
        """Classify S3 bucket data based on various factors."""
        # Check explicit classification tag
        if 'DataClassification' in tags:
            return tags['DataClassification'].upper()
        
        # Classify based on PII content
        if pii_types:
            if any(pii_type in ['ssn', 'credit_card', 'passport'] for pii_type in pii_types):
                return 'SENSITIVE'
            elif any(pii_type in ['email', 'phone', 'date_of_birth'] for pii_type in pii_types):
                return 'CONFIDENTIAL'
            else:
                return 'INTERNAL'
        
        # Classify based on bucket name patterns
        bucket_lower = bucket_name.lower()
        if any(keyword in bucket_lower for keyword in ['public', 'website', 'blog']):
            return 'PUBLIC'
        elif any(keyword in bucket_lower for keyword in ['backup', 'archive', 'logs']):
            return 'INTERNAL'
        elif any(keyword in bucket_lower for keyword in ['private', 'confidential', 'secret']):
            return 'CONFIDENTIAL'
        
        return 'INTERNAL'  # Default classification
    
    def _get_s3_retention_period(self, bucket_name: str) -> Optional[int]:
        """Get the retention period for an S3 bucket from lifecycle configuration."""
        try:
            response = self.s3_client.get_bucket_lifecycle_configuration(Bucket=bucket_name)
            rules = response.get('Rules', [])
            
            for rule in rules:
                if rule.get('Status') == 'Enabled' and 'Expiration' in rule:
                    return rule['Expiration'].get('Days')
            
            return None
            
        except ClientError:
            return None
    
    def _assess_compliance_status(self, data_classification: str, encryption_status: str, access_level: str) -> str:
        """Assess compliance status based on data classification and controls."""
        issues = []
        
        # Check encryption requirements
        if data_classification in ['SENSITIVE', 'CONFIDENTIAL'] and encryption_status == 'NOT_ENCRYPTED':
            issues.append('Missing encryption for sensitive data')
        
        # Check access controls
        if data_classification != 'PUBLIC' and access_level == 'PUBLIC_ACCESS_POSSIBLE':
            issues.append('Public access possible for non-public data')
        
        if issues:
            return f"NON_COMPLIANT: {'; '.join(issues)}"
        else:
            return 'COMPLIANT'
    
    def discover_rds_data(self) -> List[DataAsset]:
        """Discover and classify data in RDS instances."""
        logger.info("Starting RDS data discovery...")
        rds_assets = []
        
        try:
            # List RDS instances
            response = self.rds_client.describe_db_instances()
            instances = response.get('DBInstances', [])
            
            for instance in instances:
                asset = self._analyze_rds_instance(instance)
                if asset:
                    rds_assets.append(asset)
                    self._add_discovered_asset(asset)
            
            logger.info(f"Completed RDS data discovery. Found {len(rds_assets)} data assets.")
            return rds_assets
            
        except Exception as e:
            logger.error(f"RDS data discovery failed: {str(e)}")
            return []
    
    def _analyze_rds_instance(self, instance: Dict[str, Any]) -> Optional[DataAsset]:
        """Analyze a single RDS instance."""
        try:
            db_instance_id = instance['DBInstanceIdentifier']
            db_engine = instance['Engine']
            
            # Get tags
            arn = instance['DBInstanceArn']
            try:
                tags_response = self.rds_client.list_tags_for_resource(ResourceName=arn)
                tags = {tag['Key']: tag['Value'] for tag in tags_response.get('TagList', [])}
            except Exception:
                tags = {}
            
            # Check encryption
            encryption_status = 'ENCRYPTED' if instance.get('StorageEncrypted', False) else 'NOT_ENCRYPTED'
            
            # Check public accessibility
            access_level = 'PUBLIC' if instance.get('PubliclyAccessible', False) else 'PRIVATE'
            
            # Classify data (would need actual database schema analysis in production)
            data_classification = self._classify_rds_data(db_instance_id, tags, db_engine)
            
            asset = DataAsset(
                resource_arn=arn,
                resource_type="RDS_INSTANCE",
                location=instance.get('AvailabilityZone', 'unknown'),
                data_classification=data_classification,
                contains_pii=True,  # Assume RDS contains PII unless proven otherwise
                pii_types=['database_data'],  # Would need schema analysis
                encryption_status=encryption_status,
                access_level=access_level,
                last_accessed=None,
                retention_period=None,  # Would need backup retention analysis
                tags=tags,
                compliance_status=self._assess_compliance_status(data_classification, encryption_status, access_level),
                discovered_at=datetime.now(timezone.utc)
            )
            
            return asset
            
        except Exception as e:
            logger.error(f"Failed to analyze RDS instance: {str(e)}")
            return None
    
    def _classify_rds_data(self, db_instance_id: str, tags: Dict[str, str], engine: str) -> str:
        """Classify RDS instance data."""
        if 'DataClassification' in tags:
            return tags['DataClassification'].upper()
        
        # Classify based on instance name
        name_lower = db_instance_id.lower()
        if any(keyword in name_lower for keyword in ['prod', 'production', 'customer']):
            return 'SENSITIVE'
        elif any(keyword in name_lower for keyword in ['dev', 'test', 'staging']):
            return 'INTERNAL'
        
        return 'CONFIDENTIAL'  # Default for databases
    
    def generate_discovery_report(self) -> Dict[str, Any]:
        """Generate a comprehensive data discovery report."""
        if not self.discovered_assets:
            logger.warning("No data assets discovered. Run discovery methods first.")
            return {}
        
        report = {
            'discovery_summary': {
                'total_assets': len(self.discovered_assets),
                'account_id': self.account_id,
                'region': self.region,
                'discovery_timestamp': datetime.now(timezone.utc).isoformat(),
                'assets_by_type': {},
                'assets_by_classification': {},
                'compliance_status': {}
            },
            'assets': [asdict(asset) for asset in self.discovered_assets],
            'recommendations': []
        }
        
        # Calculate statistics
        for asset in self.discovered_assets:
            # By type
            asset_type = asset.resource_type
            report['discovery_summary']['assets_by_type'][asset_type] = \
                report['discovery_summary']['assets_by_type'].get(asset_type, 0) + 1
            
            # By classification
            classification = asset.data_classification
            report['discovery_summary']['assets_by_classification'][classification] = \
                report['discovery_summary']['assets_by_classification'].get(classification, 0) + 1
            
            # By compliance
            compliance = 'COMPLIANT' if asset.compliance_status == 'COMPLIANT' else 'NON_COMPLIANT'
            report['discovery_summary']['compliance_status'][compliance] = \
                report['discovery_summary']['compliance_status'].get(compliance, 0) + 1
        
        # Generate recommendations
        report['recommendations'] = self._generate_recommendations()
        
        return report
    
    def _generate_recommendations(self) -> List[Dict[str, str]]:
        """Generate recommendations based on discovered assets."""
        recommendations = []
        
        # Check for unencrypted sensitive data
        unencrypted_sensitive = [
            asset for asset in self.discovered_assets
            if asset.data_classification in ['SENSITIVE', 'CONFIDENTIAL'] 
            and asset.encryption_status == 'NOT_ENCRYPTED'
        ]
        
        if unencrypted_sensitive:
            recommendations.append({
                'priority': 'HIGH',
                'category': 'Encryption',
                'description': f'Found {len(unencrypted_sensitive)} sensitive assets without encryption',
                'remediation': 'Enable encryption for all sensitive data assets'
            })
        
        # Check for public access to non-public data
        public_access_issues = [
            asset for asset in self.discovered_assets
            if asset.data_classification != 'PUBLIC' 
            and asset.access_level in ['PUBLIC', 'PUBLIC_ACCESS_POSSIBLE']
        ]
        
        if public_access_issues:
            recommendations.append({
                'priority': 'CRITICAL',
                'category': 'Access Control',
                'description': f'Found {len(public_access_issues)} non-public assets with potential public access',
                'remediation': 'Review and restrict public access to sensitive data'
            })
        
        # Check for missing data classification tags
        unclassified_assets = [
            asset for asset in self.discovered_assets
            if 'DataClassification' not in asset.tags
        ]
        
        if unclassified_assets:
            recommendations.append({
                'priority': 'MEDIUM',
                'category': 'Data Governance',
                'description': f'Found {len(unclassified_assets)} assets without explicit data classification tags',
                'remediation': 'Add DataClassification tags to all data assets'
            })
        
        return recommendations
    
    def run_full_discovery(self) -> Dict[str, Any]:
        """Run complete data discovery across all supported AWS services."""
        logger.info("Starting full AWS data discovery...")
        
        # Discover data across services
        self.discover_s3_data()
        self.discover_rds_data()
        
        # Generate comprehensive report
        report = self.generate_discovery_report()
        
        logger.info(f"Data discovery completed. Found {len(self.discovered_assets)} total assets.")
        
        return report

def main():
    """Main function for running data discovery."""
    import argparse
    
    parser = argparse.ArgumentParser(description='AWS Data Discovery for GDPR Compliance')
    parser.add_argument('--profile', help='AWS profile to use')
    parser.add_argument('--region', default='us-east-1', help='AWS region')
    parser.add_argument('--output', default='data_discovery_report.json', help='Output file for report')
    parser.add_argument('--services', nargs='+', choices=['s3', 'rds', 'all'], 
                       default=['all'], help='Services to discover')
    
    args = parser.parse_args()
    
    try:
        # Initialize discovery engine
        discovery = AWSDataDiscovery(aws_profile=args.profile, region=args.region)
        
        # Run discovery based on specified services
        if 'all' in args.services:
            report = discovery.run_full_discovery()
        else:
            if 's3' in args.services:
                discovery.discover_s3_data()
            if 'rds' in args.services:
                discovery.discover_rds_data()
            
            report = discovery.generate_discovery_report()
        
        # Save report
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        print(f"Data discovery completed. Report saved to {args.output}")
        print(f"Found {len(discovery.discovered_assets)} data assets")
        
        # Print summary
        if report.get('discovery_summary'):
            summary = report['discovery_summary']
            print(f"\nSummary:")
            print(f"  Total Assets: {summary['total_assets']}")
            print(f"  By Type: {summary['assets_by_type']}")
            print(f"  By Classification: {summary['assets_by_classification']}")
            print(f"  Compliance Status: {summary['compliance_status']}")
            
            if report.get('recommendations'):
                print(f"\nRecommendations: {len(report['recommendations'])} items")
                for rec in report['recommendations'][:3]:  # Show first 3
                    print(f"  {rec['priority']}: {rec['description']}")
        
    except Exception as e:
        logger.error(f"Data discovery failed: {str(e)}")
        return 1
    
    return 0

if __name__ == '__main__':
    exit(main())
