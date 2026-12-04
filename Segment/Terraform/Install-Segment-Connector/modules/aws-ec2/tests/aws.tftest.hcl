# Plan-only tests for the AWS EC2 module.
# They use a fake AWS provider, so no AWS account or credentials are needed.
# Run them with: terraform test   (needs Terraform 1.7 or newer)

# A fake AWS provider. It returns fixed values for the region and partition
# so the expected ARNs and URLs can be checked exactly.
mock_provider "aws" {
  mock_data "aws_region" {
    defaults = {
      name = "us-east-1"
    }
  }

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

# Values used by every test run unless a run overrides them.
variables {
  instance_ids             = ["i-0123456789abcdef0"]
  bucket_name              = "example-bucket"
  token                    = "TEST-ONLY-TOKEN-VALUE-0001"
  installer_zip_local_path = "tests/fixtures/placeholder-installer.bin"
}

# Test 1: the default setup (token uploaded by Terraform, no KMS key).
run "default_install_plan" {
  command = plan

  # The document steps must run in this exact order.
  assert {
    condition = jsonencode([
      for s in jsondecode(aws_ssm_document.install.content).mainSteps : s.action
      ]) == jsonencode([
      "aws:runShellScript",
      "aws:downloadContent",
      "aws:downloadContent",
      "aws:downloadContent",
      "aws:runShellScript",
    ])
    error_message = "The SSM document steps are not in the expected order."
  }

  # The download steps must name the S3 files and use the S3 source type.
  assert {
    condition = alltrue([
      for s in jsondecode(aws_ssm_document.install.content).mainSteps :
      jsondecode(s.inputs.sourceInfo).path != null && s.inputs.sourceType == "S3"
      if s.action == "aws:downloadContent"
    ])
    error_message = "Every download step must use sourceType S3 and a sourceInfo JSON with a path."
  }

  # The download addresses must point at the right keys in the bucket.
  assert {
    condition = jsondecode(
      [for s in jsondecode(aws_ssm_document.install.content).mainSteps : s.inputs.sourceInfo if s.name == "downloadToken"][0]
    ).path == "https://example-bucket.s3.us-east-1.amazonaws.com/zn-segment-connector/enrollment.dat"
    error_message = "The token download address is wrong."
  }

  # The association must target the instance IDs we passed in.
  assert {
    condition     = aws_ssm_association.install.targets[0].key == "InstanceIds"
    error_message = "The association must target InstanceIds."
  }

  assert {
    condition     = jsonencode(aws_ssm_association.install.targets[0].values) == jsonencode(tolist(["i-0123456789abcdef0"]))
    error_message = "The association must target the instance IDs given in instance_ids."
  }

  assert {
    condition     = aws_ssm_association.install.wait_for_success_timeout_seconds == 1200
    error_message = "The association must wait 1200 seconds for success by default."
  }

  # The token file must be uploaded with S3's default encryption.
  assert {
    condition     = aws_s3_object.token[0].server_side_encryption == "AES256"
    error_message = "The token object must be encrypted (AES256 by default)."
  }

  # The token must not appear in the SSM document, in the script, or in the policy.
  assert {
    condition     = !strcontains(aws_ssm_document.install.content, "TEST-ONLY-TOKEN-VALUE-0001")
    error_message = "The token must not appear in the SSM document content."
  }

  assert {
    condition     = !strcontains(aws_s3_object.script.content, "TEST-ONLY-TOKEN-VALUE-0001")
    error_message = "The token must not appear in the script text."
  }

  assert {
    condition     = !strcontains(output.instance_read_policy_json, "TEST-ONLY-TOKEN-VALUE-0001")
    error_message = "The token must not appear in the IAM policy."
  }

  # The document must not contain "{{", which SSM would read as a parameter.
  assert {
    condition     = !strcontains(aws_ssm_document.install.content, "{{")
    error_message = "The SSM document must not contain {{ ."
  }

  # The document must not declare any parameters.
  assert {
    condition     = !contains(keys(jsondecode(aws_ssm_document.install.content)), "parameters")
    error_message = "The SSM document must not declare parameters."
  }

  # The instance read policy must allow only the exact objects the instances download.
  assert {
    condition = jsonencode(jsondecode(output.instance_read_policy_json).Statement[0].Resource) == jsonencode(tolist([
      "arn:aws:s3:::example-bucket/zn-segment-connector/segment-connector-linux-installer.zip",
      "arn:aws:s3:::example-bucket/zn-segment-connector/segment-connector.sh",
      "arn:aws:s3:::example-bucket/zn-segment-connector/enrollment.dat",
    ]))
    error_message = "The read policy must list only the installer zip, the script and the token object."
  }

  assert {
    condition     = !anytrue([for r in jsondecode(output.instance_read_policy_json).Statement[0].Resource : endswith(r, "*")])
    error_message = "The read policy must not use a wildcard resource."
  }

  assert {
    condition     = jsonencode(jsondecode(output.instance_read_policy_json).Statement[0].Action) == jsonencode(tolist(["s3:GetObject"]))
    error_message = "The read policy must only allow s3:GetObject."
  }

  # Without a KMS key, the policy must not mention KMS.
  assert {
    condition     = length(jsondecode(output.instance_read_policy_json).Statement) == 1
    error_message = "Without a KMS key the policy should have only the S3 read statement."
  }
}

# Test 2: a KMS key is set, so the files and the policy must use it.
run "kms_encrypted_plan" {
  command = plan

  variables {
    kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = aws_s3_object.token[0].server_side_encryption == "aws:kms"
    error_message = "With a KMS key the token object must use aws:kms encryption."
  }

  assert {
    condition     = aws_s3_object.script.kms_key_id == "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
    error_message = "The script object must use the KMS key."
  }

  assert {
    condition     = jsonencode(jsondecode(output.instance_read_policy_json).Statement[1].Action) == jsonencode(tolist(["kms:Decrypt"]))
    error_message = "With a KMS key the policy must allow kms:Decrypt on that key."
  }
}

# Test 3: the token was uploaded outside Terraform. Terraform must not create or store it.
run "external_token_plan" {
  command = plan

  variables {
    token        = ""
    token_s3_key = "outside/enrollment.dat"
  }

  assert {
    condition     = length(aws_s3_object.token) == 0
    error_message = "With token_s3_key set, Terraform must not create the token object."
  }

  # The external token's exact key must be allowed in the read policy.
  assert {
    condition     = contains(jsondecode(output.instance_read_policy_json).Statement[0].Resource, "arn:aws:s3:::example-bucket/outside/enrollment.dat")
    error_message = "The read policy must allow the external token key."
  }

  # The token download must use the external key.
  assert {
    condition = jsondecode(
      [for s in jsondecode(aws_ssm_document.install.content).mainSteps : s.inputs.sourceInfo if s.name == "downloadToken"][0]
    ).path == "https://example-bucket.s3.us-east-1.amazonaws.com/outside/enrollment.dat"
    error_message = "The token download must use token_s3_key."
  }
}

# Test 4: no token and no external key must fail with a clear error.
run "missing_token_fails" {
  command = plan

  variables {
    token = ""
  }

  expect_failures = [
    aws_s3_object.token,
  ]
}

# Test 5: uninstall keeps the same document and association, with a different action.
run "uninstall_plan" {
  command = plan

  variables {
    action = "uninstall"
  }

  assert {
    condition     = aws_ssm_association.install.targets[0].key == "InstanceIds"
    error_message = "Uninstall must still target InstanceIds."
  }

  # The rendered script must be the uninstall version.
  assert {
    condition     = strcontains(aws_s3_object.script.content, "ACTION='uninstall'")
    error_message = "With action uninstall the uploaded script must set ACTION='uninstall'."
  }
}

# Test 6: URL mode. No zip is uploaded, and the document has no zip download or zip check.
run "url_only_plan" {
  command = plan

  variables {
    installer_zip_local_path = ""
    installer_url            = "https://example.com/installer.zip"
  }

  assert {
    condition     = length(aws_s3_object.installer) == 0
    error_message = "In URL mode Terraform must not upload the installer zip."
  }

  # In URL mode the instances do not read the installer zip from S3, so the policy must not list it.
  assert {
    condition = jsonencode(jsondecode(output.instance_read_policy_json).Statement[0].Resource) == jsonencode(tolist([
      "arn:aws:s3:::example-bucket/zn-segment-connector/segment-connector.sh",
      "arn:aws:s3:::example-bucket/zn-segment-connector/enrollment.dat",
    ]))
    error_message = "In URL mode the read policy must list only the script and the token object."
  }

  assert {
    condition = jsonencode([
      for s in jsondecode(aws_ssm_document.install.content).mainSteps : s.name
      ]) == jsonencode([
      "prepareStagingFolder",
      "downloadScript",
      "downloadToken",
      "runInstallerScript",
    ])
    error_message = "In URL mode the document must have no downloadInstallerZip step, and the other steps must remain."
  }

  assert {
    condition = !anytrue([
      for c in [for s in jsondecode(aws_ssm_document.install.content).mainSteps : s if s.name == "runInstallerScript"][0].inputs.runCommand :
      strcontains(c, "segment-connector-linux-installer.zip")
    ])
    error_message = "In URL mode the run step must not check for the installer zip file."
  }

  assert {
    condition     = jsondecode(aws_ssm_document.install.content).schemaVersion == "2.2"
    error_message = "The SSM document must keep schemaVersion 2.2."
  }
}

# Test 7: both a zip and a URL are set. This must fail with a clear message.
run "rejects_both_zip_and_url" {
  command = plan

  variables {
    installer_url = "https://example.com/installer.zip"
  }

  expect_failures = [
    terraform_data.inputs_check,
  ]
}

# Test 8: neither a zip nor a URL is set. This must fail with a clear message.
run "rejects_neither_zip_nor_url" {
  command = plan

  variables {
    installer_zip_local_path = ""
    installer_url            = ""
  }

  expect_failures = [
    terraform_data.inputs_check,
  ]
}

# Test 9: a KMS value that is not an ARN must be rejected, because it goes into an IAM policy.
run "rejects_non_arn_kms_key" {
  command = plan

  variables {
    kms_key_id = "alias/foo"
  }

  expect_failures = [
    var.kms_key_id,
  ]
}

# Test 10: an alias ARN is not a key ARN. IAM kms:Decrypt on an alias does not work, so reject it.
run "rejects_alias_kms_arn" {
  command = plan

  variables {
    kms_key_id = "arn:aws:kms:us-east-1:111122223333:alias/connector"
  }

  expect_failures = [
    var.kms_key_id,
  ]
}

# Test 11: output_s3_key_prefix allows PutObject under that prefix only, and sets the SSM output location.
run "output_location_plan" {
  command = plan

  variables {
    output_s3_key_prefix = "ssm-output/"
  }

  assert {
    condition     = jsonencode(jsondecode(output.instance_read_policy_json).Statement[1].Action) == jsonencode(tolist(["s3:PutObject"]))
    error_message = "With output_s3_key_prefix the policy must allow s3:PutObject."
  }

  assert {
    condition     = jsonencode(jsondecode(output.instance_read_policy_json).Statement[1].Resource) == jsonencode(tolist(["arn:aws:s3:::example-bucket/ssm-output/*"]))
    error_message = "The output write permission must be limited to the output_s3_key_prefix folder."
  }

  assert {
    condition     = length(aws_ssm_association.install.output_location) == 1 && aws_ssm_association.install.output_location[0].s3_key_prefix == "ssm-output/"
    error_message = "The association must write its output to output_s3_key_prefix."
  }
}

# Test 12: the IAM read policy is named after the document, so two module calls do not clash.
run "policy_name_follows_document_name" {
  command = plan

  variables {
    instance_role_name = "example-instance-role"
    document_name      = "custom-connector-doc"
  }

  assert {
    condition     = aws_iam_role_policy.instance_read[0].name == "custom-connector-doc-read"
    error_message = "The inline policy name must be document_name plus -read."
  }
}

# Test 13: a document name too long for the IAM policy name must be rejected.
run "rejects_long_document_name" {
  command = plan

  variables {
    document_name = join("", [for i in range(123) : "a"])
  }

  expect_failures = [
    var.document_name,
  ]
}
