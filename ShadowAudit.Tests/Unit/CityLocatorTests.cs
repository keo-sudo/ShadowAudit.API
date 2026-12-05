using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class CityLocatorTests
{
    [Fact]
    public void Une_ciudad_y_pais() =>
        Assert.Equal("Lima, Perú", IpWhoCityLocator.Parse("""{"success":true,"city":"Lima","country":"Perú"}"""));

    [Fact]
    public void Sin_ciudad_deja_solo_el_pais() =>
        Assert.Equal("Perú", IpWhoCityLocator.Parse("""{"success":true,"city":"","country":"Perú"}"""));

    [Theory]
    [InlineData("""{"success":false,"message":"Invalid IP address"}""")]
    [InlineData("no es json")]
    [InlineData("""{"success":true}""")]
    public void Respuestas_invalidas_dan_null(string json) =>
        Assert.Null(IpWhoCityLocator.Parse(json));
}
