package client

import (
	"strings"
	"testing"
)

func TestRenderCallbackPage(t *testing.T) {
	okHTML := renderCallbackPage(true, "登录成功，可以关闭此页面回到终端。")
	for _, want := range []string{"CLI 已完成授权", "登录成功，可以关闭此页面回到终端。", "--bg:#101418"} {
		if !strings.Contains(okHTML, want) {
			t.Errorf("missing %q in success callback HTML", want)
		}
	}

	errHTML := renderCallbackPage(false, `<script>alert(1)</script>`)
	if strings.Contains(errHTML, "<script>") {
		t.Fatalf("unescaped script in error callback HTML:\n%s", errHTML)
	}
	if !strings.Contains(errHTML, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(errHTML, "无效的回调") {
		t.Errorf("unexpected error callback HTML:\n%s", errHTML)
	}
}
