# AWS Deployment Guide (Configuration Templates Only)

> **Important**: No AWS resources are provisioned automatically. Review costs and AWS Free Tier eligibility before deploying any cloud infrastructure.

## Included Templates

- `Dockerfile`: Multi-stage production build running Node 22 under a non-root `node` user on port `3000`.
- `aws/apprunner.yaml`: Managed container-less build & runtime manifest for AWS App Runner.
- `aws/ecs-task-definition.json`: AWS ECS Fargate task definition referencing AWS Secrets Manager for `GEMINI_API_KEY`.

## Option A: AWS App Runner (Simpler Managed Service)

1. Push your repository to GitHub.
2. Store `GEMINI_API_KEY` in AWS Secrets Manager (do **not** paste it in `apprunner.yaml`):
   ```bash
   aws secretsmanager create-secret \
     --name ai-cybershield/gemini-api-key \
     --secret-string '{"GEMINI_API_KEY":"YOUR_KEY"}'
   ```
3. In the AWS App Runner console, connect your GitHub repo and choose `apprunner.yaml` (or deploy from Amazon ECR using the `Dockerfile`).
4. Attach an App Runner instance IAM role with `secretsmanager:GetSecretValue` scoped strictly to the `ai-cybershield/gemini-api-key` ARN, and inject `GEMINI_API_KEY` as a runtime secret.
5. Configure health check path `/api/health` on port `3000`.

## Option B: Amazon ECS on Fargate (ECR + ALB)

1. Build and test locally first:
   ```bash
   docker build -t ai-cybershield .
   docker run --rm -p 3000:3000 -e GEMINI_API_KEY="your_key" ai-cybershield
   ```
2. Push the Docker image to a private Amazon ECR repository.
3. Update `<ACCOUNT_ID>` and `<REGION>` in `aws/ecs-task-definition.json`.
4. Place an Application Load Balancer with HTTPS (ACM TLS certificate) in front of the Fargate service and optionally attach AWS WAF rate-based rules on `/api/*`.
