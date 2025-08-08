# AWS Governance and Compliance Framework - Copilot Instructions

<!-- Use this file to provide workspace-specific custom instructions to Copilot. For more details, visit https://code.visualstudio.com/docs/copilot/copilot-customization#_use-a-githubcopilotinstructionsmd-file -->

## Project Context
This is an AWS Governance and Compliance Framework project that implements:
- CloudFormation templates for GDPR-compliant infrastructure
- Python automation scripts using boto3 for AWS governance
- AWS Config Rules for compliance monitoring and policy enforcement
- IAM policies and Service Control Policies for organization governance
- Comprehensive compliance documentation for GDPR, SOC 2, and ISO 27001

## Code Style Guidelines
- Use Python type hints for all functions and methods
- Follow AWS naming conventions for resources
- Include comprehensive error handling for AWS API calls
- Use boto3 session management for AWS operations
- Document all CloudFormation parameters and outputs
- Include validation for compliance requirements

## AWS-Specific Guidelines
- Always use least privilege principle for IAM policies
- Include proper tagging strategies for resource governance
- Implement CloudTrail logging for all governance actions
- Use AWS Config for compliance rule evaluation
- Follow AWS Well-Architected Framework principles
- Include cost optimization considerations in templates

## Security Best Practices
- Never hardcode AWS credentials or sensitive information
- Use AWS Secrets Manager or Parameter Store for sensitive data
- Implement proper encryption for data at rest and in transit
- Include MFA requirements for privileged operations
- Use temporary credentials with assumed roles
