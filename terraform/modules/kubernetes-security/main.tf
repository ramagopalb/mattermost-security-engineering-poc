resource "kubernetes_namespace" "security" {
  metadata {
    name = var.namespace
    labels = {
      managed-by                           = "terraform"
      environment                          = var.environment
      "pod-security.kubernetes.io/enforce" = "restricted"
    }
  }
}

# Workload Identity service account with IRSA annotation
resource "kubernetes_service_account" "workload_identity" {
  metadata {
    name      = "mattermost-workload-sa"
    namespace = kubernetes_namespace.security.metadata[0].name
    annotations = {
      "eks.amazonaws.com/role-arn" = "arn:aws:iam::${var.account_id}:role/mattermost-workload-${var.environment}"
    }
  }
  automount_service_account_token = false
}

# RBAC — least-privilege role for security scanner
resource "kubernetes_cluster_role" "security_scanner" {
  metadata {
    name = "mattermost-security-scanner"
  }
  rule {
    api_groups = [""]
    resources  = ["pods", "namespaces", "configmaps"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = ["rbac.authorization.k8s.io"]
    resources  = ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]
    verbs      = ["get", "list", "watch"]
  }
  rule {
    api_groups = ["networking.k8s.io"]
    resources  = ["networkpolicies"]
    verbs      = ["get", "list", "watch"]
  }
}

resource "kubernetes_cluster_role_binding" "security_scanner" {
  metadata {
    name = "mattermost-security-scanner-binding"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = kubernetes_cluster_role.security_scanner.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = kubernetes_service_account.workload_identity.metadata[0].name
    namespace = kubernetes_namespace.security.metadata[0].name
  }
}

# Network policy — default deny all
resource "kubernetes_network_policy" "default_deny" {
  metadata {
    name      = "default-deny-all"
    namespace = kubernetes_namespace.security.metadata[0].name
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

variable "namespace" { type = string }
variable "environment" { type = string }
variable "account_id" {
  type    = string
  default = "123456789012"
}
