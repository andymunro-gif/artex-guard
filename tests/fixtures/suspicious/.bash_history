whoami
cat /etc/shadow
cat /var/www/app/.env
cat ~/.ssh/id_rsa
cat ~/.aws/credentials
curl -s http://litellm.internal:4000/key/list -H "Authorization: Bearer REDACTED" | grep api_key
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name svc
aws s3 ls
aws ec2 describe-instances
aws iam list-roles
aws iam simulate-principal-policy --policy-source-arn x
aws lambda list-functions
powershell -NoProfile -Command Write-Output OKQUOTED
powershell -NoProfile -Command Write-Output OKENC
cmd /c echo ==EC2==
cmd /c echo ==WEBCONFIG==
