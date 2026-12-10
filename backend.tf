# Bucket and profile are supplied at init time so they stay out of git:
#   terraform init -backend-config=backend.hcl
terraform {
  backend "s3" {
    key          = "aws-detection-lab/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}
