using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class OuiCatalogTests
{
    [Fact]
    public void Carga_miles_de_fabricantes() => Assert.True(OuiCatalog.Count > 10000);

    [Fact]
    public void Reconoce_un_fabricante_conocido() =>
        Assert.Contains("VMware", OuiCatalog.Vendor("00-50-56-aa-bb-cc"), StringComparison.OrdinalIgnoreCase);

    [Fact]
    public void Devuelve_null_si_la_mac_no_es_valida() => Assert.Null(OuiCatalog.Vendor("abc"));

    [Fact]
    public void El_analisis_incluye_fabricante_solo_para_mac_reales()
    {
        var texto = "  192.168.0.5   00-50-56-aa-bb-cc   dinamico\n  192.168.0.6   a2-bb-cc-dd-ee-ff   dinamico";

        var r = DeviceAudit.Analyze(texto, null);

        Assert.NotNull(r);
        Assert.Contains("VMware", r!.Devices.Single(d => d.Ip == "192.168.0.5").Vendor!, StringComparison.OrdinalIgnoreCase);
        Assert.Null(r.Devices.Single(d => d.Ip == "192.168.0.6").Vendor);
    }
}