using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class DeviceGuessTests
{
    [Theory]
    [InlineData("Galaxy-S23-de-Renzo", "Samsung")]
    [InlineData("iPhone", "iPhone")]
    [InlineData("Redmi-Note-12", "Xiaomi")]
    [InlineData("DESKTOP-ABC123", "Windows")]
    [InlineData("ASUS-Vivobook", null)]
    public void Adivina_por_nombre(string nombre, string? esperado)
    {
        var kind = DeviceGuess.Describe(nombre, null, false);

        if (esperado is null) Assert.Null(kind);
        else Assert.Contains(esperado, kind);
    }

    [Fact]
    public void Un_vivobook_de_asus_no_es_un_celular_vivo() =>
        Assert.Contains("PC", DeviceGuess.Describe("ASUS-Vivobook", "ASUSTek COMPUTER INC.", false));

    [Fact]
    public void Adivina_por_fabricante() =>
        Assert.Contains("Router", DeviceGuess.Describe(null, "TP-LINK TECHNOLOGIES CO.,LTD.", false));

    [Fact]
    public void Una_mac_privada_sin_nombre_se_explica() =>
        Assert.Contains("MAC privada", DeviceGuess.Describe(null, null, true));

    [Fact]
    public void Sin_pistas_devuelve_null() => Assert.Null(DeviceGuess.Describe(null, null, false));
}

public class DeviceRouterListTests
{
    [Fact]
    public void Agrega_los_dispositivos_de_la_lista_del_router_con_nombre()
    {
        var arp = "  192.168.0.1   a4-2b-b0-11-22-33   dinamico";
        var lista = "Galaxy-S23\t192.168.0.105\ta2-11-22-33-44-55\tWireless\nRedmi-Note-12   192.168.0.106   de-ad-be-ef-00-01   5GHz";

        var r = DeviceAudit.Analyze(arp, null, lista);

        Assert.NotNull(r);
        Assert.Equal(3, r!.Total);
        var galaxy = r.Devices.Single(d => d.Ip == "192.168.0.105");
        Assert.Equal("Galaxy-S23", galaxy.Name);
        Assert.Equal("router", galaxy.Source);
        Assert.Contains("Samsung", galaxy.Kind);
        Assert.Contains("Xiaomi", r.Devices.Single(d => d.Ip == "192.168.0.106").Kind);
    }

    [Fact]
    public void Une_por_mac_si_el_dispositivo_ya_esta_en_arp()
    {
        var arp = "  192.168.0.105   a2-11-22-33-44-55   dinamico";
        var lista = "Galaxy-S23 192.168.0.105 A2-11-22-33-44-55";

        var r = DeviceAudit.Analyze(arp, null, lista);

        Assert.Equal(1, r!.Total);
        Assert.Equal("Galaxy-S23", r.Devices[0].Name);
        Assert.Equal("arp", r.Devices[0].Source);
    }

    [Fact]
    public void Usa_los_nombres_enviados_por_el_script()
    {
        var arp = "  192.168.0.9   00-50-56-aa-bb-cc   dinamico";
        var nombres = new Dictionary<string, string> { ["192.168.0.9"] = "DESKTOP-ABC" };

        var r = DeviceAudit.Analyze(arp, null, null, nombres);

        Assert.Equal("DESKTOP-ABC", r!.Devices[0].Name);
        Assert.Contains("Windows", r.Devices[0].Kind);
    }

    [Fact]
    public void Limpia_nombres_raros()
    {
        Assert.Null(DeviceAudit.CleanName("<>"));
        Assert.Equal("Galaxy-S23", DeviceAudit.CleanName("Galaxy-S23<script>".Replace("<script>", "")));
        Assert.True(DeviceAudit.CleanName(new string('a', 100))!.Length <= 40);
    }
}