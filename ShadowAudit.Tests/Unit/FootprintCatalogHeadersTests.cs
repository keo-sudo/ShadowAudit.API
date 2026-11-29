using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class FootprintCatalogHeadersTests
{
    [Fact]
    public void El_catalogo_incluye_sitios_que_solo_piden_user_agent()
    {
        Assert.Contains(FootprintCatalog.Sites, s => s.Name == "GitHub (User)");
    }
}