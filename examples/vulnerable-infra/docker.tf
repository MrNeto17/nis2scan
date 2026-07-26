resource "docker_container" "app" {
  name  = "app"
  image = "myapp:latest"
}
