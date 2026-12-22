locals {
  nva_cloud_init = "#cloud-config\n${yamlencode({
    package_update = true
    packages       = ["wireguard", "nftables", "dnsmasq", "python3"]
    write_files = [
      { path = "/etc/sysctl.d/90-idejon-lab.conf", content = "net.ipv4.ip_forward=1\nnet.ipv4.conf.all.rp_filter=2\nnet.ipv4.conf.default.rp_filter=2\n" },
      { path = "/etc/dnsmasq.d/idejon-lab.conf", content = "listen-address=127.0.0.1,${local.nva_ip},172.30.240.1\nbind-dynamic\nno-resolv\nserver=168.63.129.16\n" },
      { path = "/etc/nftables.conf", content = templatefile("${path.module}/templates/nftables.tftpl", local.nva_firewall_base) },
      { path = "/usr/local/sbin/idejon-nva-init", permissions = "0700", content = templatefile("${path.module}/templates/nva-init.sh.tftpl", {
        server_address    = var.wireguard.server_address, client_address = var.wireguard.client_address,
        client_public_key = var.wireguard.client_public_key
      }) }
    ]
    runcmd = [["/usr/local/sbin/idejon-nva-init"]]
  })}"
  # The ruleset in custom data stays as first deployed: changing it would replace the NVA.
  nva_firewall_base = { internal_cidr = "10.64.0.0/16", workload_cidrs = [] }
  # The same template with the environment rules; the readiness extension installs it in place.
  # With no environments it renders the custom-data ruleset again, which is the way back.
  nva_firewall = { internal_cidr = length(local.environment_names) == 0 ? local.nva_firewall_base.internal_cidr : local.environment_pool, workload_cidrs = [for name in local.environment_names : local.environments[name].workloads_cidr] }
  nva_ready_script = join("\n", [
    file("${path.module}/templates/nva-ready.sh"),
    templatefile("${path.module}/templates/nva-firewall.sh.tftpl", merge(local.nva_firewall, {
      nftables = templatefile("${path.module}/templates/nftables.tftpl", local.nva_firewall)
    }))
  ])
  runner_cloud_init = "#cloud-config\n${yamlencode({
    # Run before package installation; forced routing is already attached.
    bootcmd        = [["sh", "-ec", "mkdir -p /etc/systemd/resolved.conf.d; printf '[Resolve]\\nDNS=${local.nva_ip}\\nFallbackDNS=\\nDomains=~.\\n' > /etc/systemd/resolved.conf.d/90-idejon-lab.conf; systemctl restart systemd-resolved"]]
    package_update = true
    packages       = ["curl", "ca-certificates", "python3"]
    write_files = concat([
      { path = "/etc/rancher/k3s/config.yaml", permissions = "0600", content = yamlencode({
        "write-kubeconfig-mode" = "0600", "secrets-encryption" = true, "node-ip" = local.runner_ip,
        "advertise-address"     = local.runner_ip,
        "tls-san"               = [local.runner_ip], "cluster-cidr" = "10.42.0.0/16", "service-cidr" = "10.43.0.0/16",
        disable                 = ["traefik", "servicelb"]
      }) },
      { path = "/usr/local/sbin/idejon-extract-bundle.py", permissions = "0700", content = file("${path.module}/templates/extract-bundle.py") },
      { path = "/usr/local/sbin/idejon-download-bundle.py", permissions = "0700", content = file("${path.module}/templates/download-bundle.py") },
      { path = "/usr/local/sbin/idejon-k3s-init", permissions = "0700", content = templatefile("${path.module}/templates/k3s-init.sh.tftpl", {
        version = var.k3s.version, sha256 = var.k3s.sha256
      }) },
      { path = "/etc/systemd/system/k3s.service", content = "[Unit]\nDescription=Dedicated development K3s server\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=notify\nExecStart=/usr/local/bin/k3s server\nKillMode=process\nDelegate=yes\nLimitNOFILE=1048576\nTasksMax=infinity\nRestart=always\nRestartSec=5\n[Install]\nWantedBy=multi-user.target\n" },
      { path = "/etc/systemd/system/idejon-runner-enrollment.service", content = "[Unit]\nDescription=One-shot ARC enrollment, zero job capacity\nAfter=k3s.service\nRequires=k3s.service\nConditionPathExists=!/var/lib/idejon-lab/enrollment.json\n[Service]\nType=oneshot\nUMask=0077\nExecStart=/opt/idejon-lab/bin/bootstrap-runner.sh /etc/idejon-lab/enrollment.json\nRemainAfterExit=yes\n[Install]\nWantedBy=multi-user.target\n" }
    ], local.runner_rebuild_files)
    runcmd = [["/usr/local/sbin/idejon-k3s-init"]]
  })}"
  # Written only when a rebuild generation is set, so the empty default renders the same custom data as before.
  runner_rebuild_files = var.runner_rebuild_generation == "" ? [] : [
    { path = "/etc/idejon-lab/rebuild-generation", permissions = "0644", content = "${var.runner_rebuild_generation}\n" }
  ]
  # Initial install is K3s-only. An update to this existing extension performs
  # explicit enrollment without replacing the VM or creating another handler.
  runner_ready_script = join("\n", [
    file("${path.module}/templates/k3s-ready.sh"),
    var.runner_bootstrap == null ? "# Enrollment deferred pending private vault setup.\n" : templatefile("${path.module}/templates/enrollment-init.sh.tftpl", {
      config_base64      = base64encode(var.runner_bootstrap.config_json), bundle_url = var.runner_bootstrap.bundle_url,
      bundle_sha256      = var.runner_bootstrap.bundle_sha256, artifact_account = var.bootstrap_artifacts.account_name,
      artifact_container = var.bootstrap_artifacts.container_name
    })
  ])
}
