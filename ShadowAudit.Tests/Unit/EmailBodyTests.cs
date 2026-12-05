using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Unit;

public class EmailBodyTests
{
    private const string Headers = "From: Banco <aviso@banco-ejemplo.com>\nSubject: Aviso\n";

    private static EmailAnalysis Run(string body) => EmailHeaderAnalyzer.Analyze(Headers + "\n" + body);

    [Fact]
    public void Texto_con_urgencia_y_pedido_de_datos_sube_el_riesgo_y_se_resume()
    {
        var r = Run("URGENTE: tu cuenta será suspendida en 24 horas. Verifica tu cuenta y confirma tus datos aquí.");

        Assert.Equal("medio", r.Risk);
        Assert.Contains("señales sospechosas", r.Summary);
        Assert.Contains(r.Findings, f => f.Message.Contains("presiona"));
        Assert.Contains(r.Findings, f => f.Message.Contains("datos o contraseña"));
        Assert.True(r.BodyRead);
    }

    [Fact]
    public void Enlace_que_dice_una_cosa_y_abre_otra_es_alta()
    {
        var r = Run("<p>Entra a <a href=\"http://evil-site.xyz/login\">www.banco-ejemplo.com</a> ahora.</p>");

        Assert.Contains(r.Findings, f => f.Severity == "alta" && f.Message.Contains("distinto"));
        Assert.Contains("un enlace dice ir a un sitio pero lleva a otro", r.Summary);
    }

    [Fact]
    public void Enlace_a_una_ip_y_acortado_se_detectan()
    {
        var r = Run("Mira http://192.0.2.10/pago y tambien https://bit.ly/abc123");

        Assert.Equal(2, r.LinkCount);
        Assert.Contains(r.Findings, f => f.Message.Contains("dirección IP"));
        Assert.Contains(r.Findings, f => f.Message.Contains("acortados"));
    }

    [Fact]
    public void Cuerpo_normal_no_levanta_alarmas()
    {
        var r = Run("Hola, te escribo para confirmar la reunión del jueves. Saludos.");

        Assert.Equal("bajo", r.Risk);
        Assert.Contains("no es una garantía", r.Summary);
    }

    [Fact]
    public void Decodifica_quoted_printable_y_base64()
    {
        var qp = Run("Verifica tu cuenta=20ahora: http://192.0.2.5/x=\n");
        Assert.Contains(qp.Findings, f => f.Message.Contains("dirección IP"));

        var html = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("<a href=\"http://evil.xyz\">www.paypal.com</a> urgente"));
        var b64 = Run("Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n" + html + "\n");
        Assert.Contains(b64.Findings, f => f.Message.Contains("distinto"));
    }

    [Fact]
    public void Sin_cuerpo_avisa_que_no_se_leyo()
    {
        var r = EmailHeaderAnalyzer.Analyze(Headers);

        Assert.False(r.BodyRead);
    }
}
