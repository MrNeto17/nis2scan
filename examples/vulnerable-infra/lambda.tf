resource "aws_lambda_function" "webhook_handler" {
  function_name = "webhook-handler"
  runtime       = "nodejs12.x"
  handler       = "index.handler"
}
