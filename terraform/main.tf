# OpenSOC-Legal — Infrastructure as Code
# Phase 1: provision the local Docker stack (SIEM + TheHive + network) reproducibly,
# instead of clicking through VirtualBox/Docker Desktop manually.

terraform {
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}

provider "docker" {}

resource "docker_network" "opensoc_legal" {
  name = "opensoc-legal"
}

# Example target for Phase 1 — uncomment and complete once docker-compose services
# are validated, or manage everything here instead of docker-compose.
#
# resource "docker_image" "wazuh_manager" {
#   name = "wazuh/wazuh-manager:4.x"
# }
#
# resource "docker_container" "wazuh_manager" {
#   name  = "wazuh-manager"
#   image = docker_image.wazuh_manager.image_id
#   networks_advanced {
#     name = docker_network.opensoc_legal.name
#   }
#   ports {
#     internal = 55000
#     external = 55000
#   }
# }
