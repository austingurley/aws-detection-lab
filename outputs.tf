output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "detection_function" {
  value = aws_lambda_function.detections.function_name
}
