using ShadowAudit.API.Models;
using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class AccessAuditTests
{
    private static readonly DateTime Now = new(2026, 11, 28, 12, 0, 0, DateTimeKind.Utc);

    private static AccessEvent Ok(string ip, string agent, DateTime at) => new("LoginSuccess", ip, agent, at);

    private static AccessEvent Fail(DateTime at) => new("LoginFailed", "1.2.3.4", "ua", at);

    [Fact]
    public void Sin_historial_anterior_no_marca_ips_nuevas()
    {
        var r = AccessAudit.Analyze(new[] { Ok("1.1.1.1", "A", Now.AddHours(-1)) }, Now);

        Assert.False(r.HasBaseline);
        Assert.Equal(RiskLevels.Low, r.Risk);
        Assert.Empty(r.NewIps);
    }

    [Fact]
    public void Una_ip_nueva_con_historial_sube_a_medio_y_se_oculta()
    {
        var r = AccessAudit.Analyze(new[]
        {
            Ok("1.1.1.1", "A", Now.AddDays(-10)),
            Ok("9.9.9.9", "A", Now.AddDays(-1))
        }, Now);

        Assert.Equal(RiskLevels.Medium, r.Risk);
        Assert.Equal("9.9.9.x", Assert.Single(r.NewIps));
    }

    [Fact]
    public void Un_navegador_nuevo_con_historial_sube_a_medio()
    {
        var r = AccessAudit.Analyze(new[]
        {
            Ok("1.1.1.1", "Chrome", Now.AddDays(-10)),
            Ok("1.1.1.1", "Firefox", Now.AddDays(-1))
        }, Now);

        Assert.Equal(RiskLevels.Medium, r.Risk);
        Assert.Single(r.NewDevices);
    }

    [Fact]
    public void Cinco_fallos_en_24_horas_son_medio_y_diez_son_alto()
    {
        var cinco = Enumerable.Range(0, 5).Select(_ => Fail(Now.AddHours(-1))).ToArray();
        var diez = Enumerable.Range(0, 10).Select(_ => Fail(Now.AddHours(-1))).ToArray();

        Assert.Equal(RiskLevels.Medium, AccessAudit.Analyze(cinco, Now).Risk);
        Assert.Equal("alto", AccessAudit.Analyze(diez, Now).Risk);
    }

    [Fact]
    public void La_reutilizacion_de_token_es_riesgo_alto()
    {
        var r = AccessAudit.Analyze(new[] { new AccessEvent("RefreshTokenReuse", "1.1.1.1", "A", Now.AddDays(-1)) }, Now);

        Assert.Equal("alto", r.Risk);
    }

    [Fact]
    public void Tres_ips_en_una_hora_suben_a_medio()
    {
        var r = AccessAudit.Analyze(new[]
        {
            Ok("1.1.1.1", "A", Now.AddMinutes(-50)),
            Ok("2.2.2.2", "A", Now.AddMinutes(-40)),
            Ok("3.3.3.3", "A", Now.AddMinutes(-30))
        }, Now);

        Assert.Equal(RiskLevels.Medium, r.Risk);
    }

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", "Chrome en Windows")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0", "Edge en Windows")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile Safari/604.1", "Safari en iPhone")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "Firefox en Linux")]
    [InlineData("", "Dispositivo desconocido")]
    public void Nombra_el_dispositivo_por_navegador_y_sistema(string agent, string expected) =>
        Assert.Equal(expected, AccessAudit.DeviceName(agent));

    [Fact]
    public void Agrupa_los_ingresos_por_dispositivo_y_marca_los_nuevos()
    {
        const string chrome = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36";
        const string phone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile Safari/604.1";
        var r = AccessAudit.Analyze(new[]
        {
            Ok("1.1.1.1", chrome, Now.AddDays(-20)),
            Ok("1.1.1.1", chrome, Now.AddDays(-1)),
            Ok("1.1.1.1", phone, Now.AddDays(-1))
        }, Now);

        Assert.NotNull(r.Devices);
        Assert.Equal(2, r.Devices!.Count);
        var pc = r.Devices.Single(d => d.Name == "Chrome en Windows");
        Assert.Equal(2, pc.Logins);
        Assert.False(pc.IsNew);
        Assert.True(r.Devices.Single(d => d.Name == "Safari en iPhone").IsNew);
    }

    [Theory]
    [InlineData("172.18.0.1", "Red local (tu equipo)")]
    [InlineData("192.168.1.5", "Red local (tu equipo)")]
    [InlineData("::1", "Red local (tu equipo)")]
    public void Una_ip_privada_se_muestra_como_red_local(string ip, string expected)
    {
        var r = AccessAudit.Analyze(new[] { Ok(ip, "Chrome/120 Windows", Now.AddDays(-1)) }, Now);

        Assert.Equal(expected, r.Devices![0].Country);
    }

    [Fact]
    public void Una_ip_publica_sin_pais_queda_sin_ubicacion()
    {
        var r = AccessAudit.Analyze(new[] { Ok("8.8.8.8", "Chrome/120 Windows", Now.AddDays(-1)) }, Now, _ => null);

        Assert.Null(r.Devices![0].Country);
    }

    [Theory]
    [InlineData("10.0.0.4", true)]
    [InlineData("172.18.0.1", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("unknown", false)]
    public void Detecta_ips_privadas(string ip, bool expected) =>
        Assert.Equal(expected, AccessAudit.IsPrivate(ip));
}
