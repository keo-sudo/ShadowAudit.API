using ShadowAudit.API.Models;
using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class GeoIpTests
{
    [Fact]
    public void Carga_la_tabla() => Assert.True(GeoIp.Count > 10000);

    [Fact]
    public void Reconoce_una_ip_publica_conocida() => Assert.Equal("US", GeoIp.Country("8.8.8.8"));

    [Theory]
    [InlineData("192.168.0.5")]
    [InlineData("10.0.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("172.29.247.12")]
    [InlineData("::1")]
    [InlineData("abc")]
    [InlineData("")]
    public void Ips_locales_o_invalidas_no_tienen_pais(string ip) => Assert.Null(GeoIp.Country(ip));
}

public class AccessCountryTests
{
    private static readonly DateTime Now = new(2026, 11, 28, 12, 0, 0, DateTimeKind.Utc);

    private static AccessEvent Ok(string ip, DateTime at) => new("LoginSuccess", ip, "A", at);

    private static string? Fake(string ip) => ip.StartsWith("1.") ? "PE" : ip.StartsWith("9.") ? "US" : null;

    [Fact]
    public void Un_pais_nuevo_con_historial_sube_a_medio()
    {
        var r = AccessAudit.Analyze(new[] { Ok("1.1.1.1", Now.AddDays(-10)), Ok("9.9.9.9", Now.AddDays(-1)) }, Now, Fake);

        Assert.Equal(RiskLevels.Medium, r.Risk);
        Assert.Equal("US", Assert.Single(r.NewCountries!));
        Assert.Equal("9.9.9.x (US)", Assert.Single(r.NewIps));
    }

    [Fact]
    public void Una_ip_nueva_del_mismo_pais_no_marca_pais_nuevo()
    {
        var r = AccessAudit.Analyze(new[] { Ok("1.1.1.1", Now.AddDays(-10)), Ok("1.2.2.2", Now.AddDays(-1)) }, Now, Fake);

        Assert.Empty(r.NewCountries!);
        Assert.Equal("1.2.2.x (PE)", Assert.Single(r.NewIps));
    }

    [Fact]
    public void Sin_tabla_de_paises_todo_sigue_igual()
    {
        var r = AccessAudit.Analyze(new[] { Ok("1.1.1.1", Now.AddDays(-10)), Ok("9.9.9.9", Now.AddDays(-1)) }, Now);

        Assert.Empty(r.NewCountries!);
        Assert.Equal("9.9.9.x", Assert.Single(r.NewIps));
    }
}