resource "aws_s3_bucket" "receipts" {
  bucket = "demo-receipts"
  acl    = "public-read"
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
}
