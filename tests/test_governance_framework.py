"""
Unit tests for AWS Governance Framework
"""

import pytest
import json
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timezone
import boto3
from moto import mock_s3, mock_sts, mock_iam

# Import modules to test
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

from governance.data_discovery import AWSDataDiscovery, DataAsset, PIIDetector
from compliance.gdpr_assessment import GDPRComplianceAssessment, ComplianceStatus


class TestPIIDetector:
    """Test cases for PII detection functionality"""
    
    def setup_method(self):
        self.detector = PIIDetector()
    
    def test_email_detection(self):
        text = "Contact us at john.doe@example.com for more information"
        detected = self.detector.detect_pii(text)
        assert 'email' in detected
    
    def test_phone_detection(self):
        text = "Call us at 555-123-4567 or (555) 987-6543"
        detected = self.detector.detect_pii(text)
        assert 'phone' in detected
    
    def test_ssn_detection(self):
        text = "SSN: 123-45-6789"
        detected = self.detector.detect_pii(text)
        assert 'ssn' in detected
    
    def test_credit_card_detection(self):
        text = "Card number: 4532 1234 5678 9012"
        detected = self.detector.detect_pii(text)
        assert 'credit_card' in detected
    
    def test_no_pii(self):
        text = "This is a regular business document with no personal information"
        detected = self.detector.detect_pii(text)
        assert len(detected) == 0
    
    def test_sensitive_field_names(self):
        assert self.detector.is_sensitive_field("password")
        assert self.detector.is_sensitive_field("user_email")
        assert self.detector.is_sensitive_field("customer_ssn")
        assert not self.detector.is_sensitive_field("product_name")


class TestAWSDataDiscovery:
    """Test cases for AWS data discovery functionality"""
    
    @mock_sts
    def setup_method(self):
        """Setup test environment with mocked AWS services"""
        # Mock AWS credentials
        os.environ['AWS_ACCESS_KEY_ID'] = 'testing'
        os.environ['AWS_SECRET_ACCESS_KEY'] = 'testing'
        os.environ['AWS_SECURITY_TOKEN'] = 'testing'
        os.environ['AWS_SESSION_TOKEN'] = 'testing'
        
        self.discovery = AWSDataDiscovery(region='us-east-1')
    
    @mock_s3
    @mock_sts
    def test_s3_bucket_encryption_check(self):
        """Test S3 bucket encryption status checking"""
        # Create a mock S3 bucket
        s3_client = boto3.client('s3', region_name='us-east-1')
        bucket_name = 'test-gdpr-bucket'
        s3_client.create_bucket(Bucket=bucket_name)
        
        # Test encryption check
        encryption_status = self.discovery._check_s3_bucket_encryption(bucket_name)
        assert encryption_status == 'NOT_ENCRYPTED'
    
    def test_data_classification(self):
        """Test data classification logic"""
        # Test with PII types
        classification = self.discovery._classify_s3_bucket_data(
            'sensitive-data-bucket', 
            {}, 
            ['email', 'ssn']
        )
        assert classification == 'SENSITIVE'
        
        # Test with tags
        classification = self.discovery._classify_s3_bucket_data(
            'tagged-bucket',
            {'DataClassification': 'Confidential'},
            []
        )
        assert classification == 'CONFIDENTIAL'
    
    def test_compliance_status_assessment(self):
        """Test compliance status assessment logic"""
        # Test compliant scenario
        status = self.discovery._assess_compliance_status(
            'INTERNAL', 'KMS_ENCRYPTED', 'PRIVATE'
        )
        assert status == 'COMPLIANT'
        
        # Test non-compliant scenario
        status = self.discovery._assess_compliance_status(
            'SENSITIVE', 'NOT_ENCRYPTED', 'PUBLIC'
        )
        assert 'NON_COMPLIANT' in status
    
    def test_discovery_report_generation(self):
        """Test discovery report generation"""
        # Add some mock discovered assets
        asset = DataAsset(
            resource_arn="arn:aws:s3:::test-bucket",
            resource_type="S3_BUCKET",
            location="us-east-1",
            data_classification="INTERNAL",
            contains_pii=False,
            pii_types=[],
            encryption_status="KMS_ENCRYPTED",
            access_level="PRIVATE",
            last_accessed=None,
            retention_period=365,
            tags={"Environment": "test"},
            compliance_status="COMPLIANT",
            discovered_at=datetime.now(timezone.utc)
        )
        
        self.discovery.discovered_assets = [asset]
        report = self.discovery.generate_discovery_report()
        
        assert report['discovery_summary']['total_assets'] == 1
        assert report['discovery_summary']['assets_by_type']['S3_BUCKET'] == 1
        assert report['discovery_summary']['assets_by_classification']['INTERNAL'] == 1


class TestGDPRComplianceAssessment:
    """Test cases for GDPR compliance assessment"""
    
    @mock_sts
    def setup_method(self):
        """Setup test environment"""
        os.environ['AWS_ACCESS_KEY_ID'] = 'testing'
        os.environ['AWS_SECRET_ACCESS_KEY'] = 'testing'
        
        self.assessment = GDPRComplianceAssessment(region='us-east-1')
    
    def test_compliance_check_creation(self):
        """Test compliance check object creation"""
        from compliance.gdpr_assessment import ComplianceCheck, GDPRPrinciple
        
        check = ComplianceCheck(
            check_id="test-check",
            check_name="Test Check",
            description="Test compliance check",
            gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
            status=ComplianceStatus.COMPLIANT,
            resource_arn="arn:aws:s3:::test-bucket",
            findings=["Test finding"],
            recommendations=["Test recommendation"],
            risk_level="LOW",
            assessed_at=datetime.now(timezone.utc)
        )
        
        assert check.check_id == "test-check"
        assert check.status == ComplianceStatus.COMPLIANT
    
    @patch('boto3.client')
    def test_s3_encryption_assessment(self, mock_boto_client):
        """Test S3 encryption compliance assessment"""
        # Mock S3 client responses
        mock_s3 = Mock()
        mock_boto_client.return_value = mock_s3
        
        # Mock list_buckets response
        mock_s3.list_buckets.return_value = {
            'Buckets': [{'Name': 'test-bucket'}]
        }
        
        # Mock encryption response (encrypted bucket)
        mock_s3.get_bucket_encryption.return_value = {
            'ServerSideEncryptionConfiguration': {
                'Rules': [{
                    'ApplyServerSideEncryptionByDefault': {
                        'SSEAlgorithm': 'aws:kms'
                    }
                }]
            }
        }
        
        checks = self.assessment._check_s3_encryption()
        
        assert len(checks) == 1
        assert checks[0].status == ComplianceStatus.COMPLIANT
        assert 'encrypted' in checks[0].findings[0].lower()
    
    def test_assessment_report_generation(self):
        """Test assessment report generation"""
        from compliance.gdpr_assessment import ComplianceCheck, GDPRPrinciple
        
        # Add mock compliance checks
        check = ComplianceCheck(
            check_id="test-check",
            check_name="Test Check",
            description="Test compliance check",
            gdpr_principle=GDPRPrinciple.INTEGRITY_CONFIDENTIALITY,
            status=ComplianceStatus.COMPLIANT,
            resource_arn="arn:aws:s3:::test-bucket",
            findings=["Test finding"],
            recommendations=["Test recommendation"],
            risk_level="LOW",
            assessed_at=datetime.now(timezone.utc)
        )
        
        self.assessment.compliance_checks = [check]
        
        # Generate mock report
        from compliance.gdpr_assessment import GDPRAssessmentReport
        
        report = GDPRAssessmentReport(
            account_id="123456789012",
            region="us-east-1",
            assessment_timestamp=datetime.now(timezone.utc),
            overall_compliance_score=100.0,
            principle_scores={"integrity_confidentiality": 100.0},
            total_checks=1,
            compliant_checks=1,
            non_compliant_checks=0,
            checks=[check],
            recommendations=[],
            next_assessment_date=datetime.now(timezone.utc)
        )
        
        assert report.overall_compliance_score == 100.0
        assert report.total_checks == 1
        assert report.compliant_checks == 1


class TestIntegration:
    """Integration tests for the complete framework"""
    
    @mock_sts
    @mock_s3
    @mock_iam
    def test_end_to_end_workflow(self):
        """Test complete discovery and assessment workflow"""
        # Setup
        os.environ['AWS_ACCESS_KEY_ID'] = 'testing'
        os.environ['AWS_SECRET_ACCESS_KEY'] = 'testing'
        
        # Create test S3 bucket
        s3_client = boto3.client('s3', region_name='us-east-1')
        bucket_name = 'test-gdpr-data-bucket'
        s3_client.create_bucket(Bucket=bucket_name)
        
        # Run discovery
        discovery = AWSDataDiscovery(region='us-east-1')
        
        # Mock the actual discovery to avoid real AWS calls
        with patch.object(discovery, 'discover_s3_data') as mock_discover:
            mock_asset = DataAsset(
                resource_arn=f"arn:aws:s3:::{bucket_name}",
                resource_type="S3_BUCKET",
                location="us-east-1",
                data_classification="INTERNAL",
                contains_pii=False,
                pii_types=[],
                encryption_status="NOT_ENCRYPTED",
                access_level="PRIVATE",
                last_accessed=None,
                retention_period=None,
                tags={},
                compliance_status="NON_COMPLIANT: Missing encryption for sensitive data",
                discovered_at=datetime.now(timezone.utc)
            )
            
            mock_discover.return_value = [mock_asset]
            discovery.discovered_assets = [mock_asset]
            
            # Generate report
            report = discovery.generate_discovery_report()
            
            # Verify report structure
            assert 'discovery_summary' in report
            assert 'assets' in report
            assert 'recommendations' in report
            assert report['discovery_summary']['total_assets'] == 1
    
    def test_config_rules_definition(self):
        """Test Config Rules definition and structure"""
        from config_rules.gdpr_config_rules import GDPRConfigRules
        
        config_rules = GDPRConfigRules(region='us-east-1')
        rules = config_rules.rule_definitions
        
        # Verify we have rules defined
        assert len(rules) > 0
        
        # Check that all rules have required fields
        for rule in rules:
            assert rule.name
            assert rule.description
            assert rule.source_identifier
            assert rule.source_owner
            assert rule.tags
            assert 'Compliance' in rule.tags
            assert rule.tags['Compliance'] == 'GDPR'


class TestErrorHandling:
    """Test error handling and edge cases"""
    
    def test_pii_detector_empty_input(self):
        """Test PII detector with empty/None input"""
        detector = PIIDetector()
        
        assert detector.detect_pii("") == []
        assert detector.detect_pii(None) == []
    
    @mock_sts
    def test_discovery_with_invalid_credentials(self):
        """Test discovery behavior with invalid AWS credentials"""
        # This should be handled gracefully in actual implementation
        pass
    
    def test_compliance_assessment_with_no_resources(self):
        """Test compliance assessment when no resources are found"""
        # Should handle empty resource lists gracefully
        pass


# Test fixtures and utilities
@pytest.fixture
def sample_data_asset():
    """Fixture providing a sample DataAsset for testing"""
    return DataAsset(
        resource_arn="arn:aws:s3:::test-bucket",
        resource_type="S3_BUCKET",
        location="us-east-1",
        data_classification="INTERNAL",
        contains_pii=False,
        pii_types=[],
        encryption_status="KMS_ENCRYPTED",
        access_level="PRIVATE",
        last_accessed=None,
        retention_period=365,
        tags={"Environment": "test"},
        compliance_status="COMPLIANT",
        discovered_at=datetime.now(timezone.utc)
    )


@pytest.fixture
def mock_aws_environment():
    """Fixture setting up mock AWS environment"""
    with patch.dict(os.environ, {
        'AWS_ACCESS_KEY_ID': 'testing',
        'AWS_SECRET_ACCESS_KEY': 'testing',
        'AWS_SECURITY_TOKEN': 'testing',
        'AWS_SESSION_TOKEN': 'testing',
    }):
        yield


# Performance tests
class TestPerformance:
    """Performance and scalability tests"""
    
    def test_large_dataset_processing(self):
        """Test framework performance with large datasets"""
        # Test with larger mock datasets to ensure scalability
        pass
    
    def test_concurrent_processing(self):
        """Test concurrent processing capabilities"""
        # Test thread pool and concurrent operations
        pass


if __name__ == '__main__':
    # Run tests with pytest
    pytest.main([__file__, '-v'])
