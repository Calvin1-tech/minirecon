# 授权使用与免责 / Authorized Use & Disclaimer

> 代码许可是 GPL-3.0（见 `LICENSE`）；这份文档管的是**用法**，不是代码许可。
>
> 这份文档不是法律意见，也不能替代你所在国家/地区的法律与目标方的书面授权。
> 它只说明一件事：**这个工具被设计成什么用途，以及你不该拿它做什么。**

## 一句话

只对**你拥有的、或已获得明确书面授权**的目标使用。未经授权扫描、探测或攻击他人系统，在几乎所有司法管辖区都是违法的。

## 代码里已经做的限制

- **默认只允许本机 / 内网**：`localhost`、`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`、`.local` 直接放行，其它地址一律先拦。
- **公网要过三道闸**：命令行 `--authorized` + 交互时手输目标主机名 + 非交互再补 `--yes`；Web 控制台必须勾选「我已获得目标授权」。
- **不内置利用代码**：没有 getshell、提权、持久化、批量打点。`sqlmap` 模块会拦截 `--os-shell / --os-pwn / --file-write` 这类接管类参数。
- **靶场只绑 127.0.0.1**：练习用的故意带洞小站不会监听公网。
- **不发包的模块不设闸门**：`shodan`（只读公开索引）、`codec`、`jwt`、`dns` 等不会向目标发包，因此不需要授权确认。

这些限制是**护栏，不是许可证**。它们降低误用概率，但不能把未授权行为变成合法行为。

## 你可以用它做什么

- 对自己拥有或负责的系统做资产盘点、暴露面检查、漏洞自查与修复验证。
- 在获得**书面授权**（渗透测试合同、授权书、漏洞赏金项目 scope）的范围内做测试，并遵守 scope 里写的域名、IP、时间窗和禁止项。
- 在本地靶场（`python3 minirecon.py lab start`）学习，靶场是故意带洞的，随便打。
- 教学、演示、写文章时引用它的输出（请打码真实 IP / 域名 / 凭据）。

## 你不该用它做什么

- 扫描、探测、攻击任何没有授权的公网目标——包括「只是看看开了什么端口」。
- 把扫描结果当成「漏洞结论」直接对外发布；端口开着不等于有洞，需要人工确认。
- 用 `payload` 模块生成的反向 shell 去连任何非自己控制的机器。
- 绕过目标方的访问控制、限速或 WAF 规则继续打。
- 把别人的资产数据、报告、截图原样转卖或公开。

## 发现别人的漏洞时

1. **停止**：不要继续深入，不要下载数据，不要横向移动。
2. **记录**：时间、目标、你做了什么、看到了什么（只留必要证据）。
3. **报告**：优先走对方公开的 security.txt / 漏洞赏金平台 / 安全邮箱；没有渠道就联系其服务商。
4. **不要公开**：在对方修复并同意之前，不披露细节。

## 免责声明 / Disclaimer

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

使用本工具即表示你理解：**你是否拥有对目标的授权、以及由此产生的一切后果，由你本人承担。**
作者与贡献者不对任何误用、数据丢失、服务中断或法律责任负责。
