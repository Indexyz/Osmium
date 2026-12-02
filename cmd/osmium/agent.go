package main

import (
	"github.com/spf13/cobra"

	"github.com/indexyz/osmium/internal/agent"
)

func newAgentCmd() *cobra.Command {
	var (
		cfgPath string
		cli     agent.CLIOptions
	)
	c := &cobra.Command{
		Use:   "agent",
		Short: "运行主机 Agent（只转发到本机配置的 sshd；边缘设备请用更小的 osmium-agent）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return agent.RunWithCLI(cfgPath, cmd.Flags().Changed("config"), cli, version, newLogger())
		},
	}
	c.Flags().StringVarP(&cfgPath, "config", "c", "agent.json", "Agent 配置文件")
	c.Flags().StringVar(&cli.ServerURL, "server-url", "", "覆盖 server_url（如 wss://ssh.example.com:8443）")
	c.Flags().StringVar(&cli.ServerCA, "server-ca", "", "覆盖 server_ca（服务端 TLS CA 证书路径）")
	c.Flags().StringVar(&cli.ServerName, "server-name", "", "覆盖 server_name（TLS SNI 名称）")
	c.Flags().StringVar(&cli.DNSServer, "dns-server", "", "覆盖 dns_server（用于解析 server_url 的上游 DNS IP 或 IP:port，如 127.0.0.1:5353）")
	c.Flags().StringVar(&cli.TokenFile, "token-file", "", "从文件读取 Token（自动识别 osm_ak_ 注册密钥或 osm_nt_ 节点凭据）")
	c.Flags().StringVar(&cli.NodeLabelsFile, "node-labels-file", "", "从文件读取节点策略标签（兼容 JSON 与 key=value，重连自动重读）")
	c.Flags().StringVar(&cli.NodeLabelsFile, "labels-file", "", "--node-labels-file 的简写别名")
	c.Flags().StringVar(&cli.StateFile, "state-file", "", "覆盖 state_file（持久节点凭据状态文件路径）")
	c.Flags().StringVar(&cli.HostID, "host-id", "", "覆盖注册时的 host_id")
	c.Flags().StringVar(&cli.DisplayName, "display-name", "", "覆盖注册时的 display_name")
	c.Flags().StringVar(&cli.SSHTarget, "ssh-target", "", "覆盖本机转发目标 ssh_target（默认 127.0.0.1:22）")
	return c
}
