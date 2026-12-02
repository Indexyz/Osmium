// Command osmium-agent is the standalone host Agent for small edge devices.
// It links only what the Agent needs (no cobra, Server, CLI or templates);
// `osmium agent` in the main binary is equivalent.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/indexyz/osmium/internal/agent"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	var cli agent.CLIOptions
	cfg := flag.String("c", "agent.json", "Agent 配置文件")
	flag.StringVar(cfg, "config", "agent.json", "Agent 配置文件")
	flag.StringVar(&cli.ServerURL, "server-url", "", "覆盖 server_url（如 wss://ssh.example.com:8443）")
	flag.StringVar(&cli.ServerCA, "server-ca", "", "覆盖 server_ca（服务端 TLS CA 证书路径）")
	flag.StringVar(&cli.ServerName, "server-name", "", "覆盖 server_name（TLS SNI 名称）")
	flag.StringVar(&cli.DNSServer, "dns-server", "", "覆盖 dns_server（用于解析 server_url 的上游 DNS IP 或 IP:port，如 127.0.0.1:5353）")
	flag.StringVar(&cli.TokenFile, "token-file", "", "从文件读取 Token（自动识别 osm_ak_ 注册密钥或 osm_nt_ 节点凭据）")
	flag.StringVar(&cli.NodeLabelsFile, "node-labels-file", "", "从文件读取节点策略标签（兼容 JSON 与 key=value，重连自动重读）")
	flag.StringVar(&cli.NodeLabelsFile, "labels-file", "", "node-labels-file 的简写别名")
	flag.StringVar(&cli.StateFile, "state-file", "", "覆盖 state_file（持久节点凭据状态文件路径）")
	flag.StringVar(&cli.HostID, "host-id", "", "覆盖注册时的 host_id")
	flag.StringVar(&cli.DisplayName, "display-name", "", "覆盖注册时的 display_name")
	flag.StringVar(&cli.SSHTarget, "ssh-target", "", "覆盖本机转发目标 ssh_target（默认 127.0.0.1:22）")
	showVersion := flag.Bool("version", false, "打印版本并退出")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "用法: osmium-agent [-c agent.json] [--token-file path] [--labels-file path]\n\n运行主机 Agent，只转发到本机配置的 sshd。\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *showVersion {
		fmt.Println(version)
		return
	}
	cfgExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "c" || f.Name == "config" {
			cfgExplicit = true
		}
	})
	if err := agent.RunWithCLI(*cfg, cfgExplicit, cli, version, slog.New(slog.NewJSONHandler(os.Stderr, nil))); err != nil {
		fmt.Fprintln(os.Stderr, "osmium-agent:", err)
		os.Exit(1)
	}
}
