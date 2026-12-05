using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using ShadowAudit.API.Services;

namespace ShadowAudit.Tests.Support;

// La API completa, en memoria. Cada cliente de prueba simula venir de una IP distinta
// (cabecera X-Test-Ip) para que los limites de solicitudes por IP no se mezclen entre pruebas.
// El escaner web usa DNS, TLS y HTTP falsos: nunca sale a internet.
public sealed class TestApiFactory : WebApplicationFactory<Program>
{
    private static int _ipCounter;

    public FakeDnsTxtResolver Dns { get; } = new();

    public FakeTlsProbe Tls { get; } = new();

    public FakeMailDomainChecker Mail { get; } = new();

    public FakeEmailVerifier Verifier { get; } = new();

    public FakeServerPublicIp ServerIp { get; } = new();

    public FakeCityLocator Cities { get; } = new();

    public Func<SentRequest, HttpResponseMessage> SiteResponder { get; set; } = FakeSites.Healthy;

    public FakeHttpHandler SiteHandler { get; }

    // Respuesta falsa de XposedOrNot (filtraciones de un correo). Por defecto: 1 filtracion con contrasenas en texto plano.
    public Func<SentRequest, HttpResponseMessage> BreachResponder { get; set; } = _ =>
        FakeHttpHandler.Response(System.Net.HttpStatusCode.OK, FakeBreaches.OneBreach);

    public FakeHttpHandler BreachHandler { get; }

    public TestApiFactory()
    {
        SiteHandler = new FakeHttpHandler(request => SiteResponder(request));
        BreachHandler = new FakeHttpHandler(request => BreachResponder(request));
        WebScanner.DefaultProbeDelay = TimeSpan.Zero;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureServices(services =>
        {
            services.AddTransient<IStartupFilter, TestIpStartupFilter>();
        });

        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IDnsTxtResolver>(Dns);
            services.AddSingleton<ITlsProbe>(Tls);
            services.AddSingleton<IMailDomainChecker>(Mail);
            services.AddSingleton<IEmailVerifier>(Verifier);
            services.AddSingleton<IServerPublicIp>(ServerIp);
            services.AddSingleton<ICityLocator>(Cities);
            services.AddHttpClient<BreachService>()
                .ConfigurePrimaryHttpMessageHandler(() => BreachHandler)
                .SetHandlerLifetime(Timeout.InfiniteTimeSpan);
            services.AddHttpClient<SiteProbe>()
                .ConfigurePrimaryHttpMessageHandler(() => SiteHandler)
                .SetHandlerLifetime(Timeout.InfiniteTimeSpan);
        });
    }

    public static string NextIp()
    {
        var n = Interlocked.Increment(ref _ipCounter);
        return $"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}";
    }

    public HttpClient NewClient(string? ip = null)
    {
        var client = CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        });
        client.DefaultRequestHeaders.Add(TestIpStartupFilter.HeaderName, ip ?? NextIp());
        return client;
    }
}

public sealed class TestIpStartupFilter : IStartupFilter
{
    public const string HeaderName = "X-Test-Ip";

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, nextMiddleware) =>
        {
            if (context.Request.Headers.TryGetValue(HeaderName, out var value) &&
                IPAddress.TryParse(value.ToString(), out var ip))
            {
                context.Connection.RemoteIpAddress = ip;
            }

            await nextMiddleware();
        });

        next(app);
    };
}

public static class FakeBreaches
{
    public const string OneBreach = """{"ExposedBreaches":{"breaches_details":[{"breach":"AlienStealerLogs","details":"Stealer logs from a Telegram channel.","domain":"","industry":"Miscellaneous","password_risk":"plaintext","references":"","xposed_data":"Email addresses;Passwords","xposed_date":"2025","xposed_records":299646818}]}}""";

    public const string Real = """{"BreachMetrics":{"risk":[{"risk_label":"Moderate","risk_score":31}]},"ExposedBreaches":{"breaches_details":[{"breach":"AlienStealerLogs","details":"ALIEN TXTBASE, a stealer log collection.","password_risk":"plaintext","references":"","xposed_data":"Email addresses;Passwords","xposed_date":"2025","xposed_records":299646818},{"breach":"Alleged-SOCRadar","details":"Scraped emails.","password_risk":"unknown","references":"https://socradar.io/response","xposed_data":"Email addresses","xposed_date":"2024","xposed_records":282977267},{"breach":"SoarGames","details":"Gaming website breach.","password_risk":"easytocrack","references":"","xposed_data":"Usernames;Passwords;Email addresses;IP addresses","xposed_date":"2019","xposed_records":4780546},{"breach":"Canva","details":"Design company breach.","password_risk":"unknown","references":"javascript:alert(1)","xposed_data":"Email addresses;Names;Usernames","xposed_date":"2019","xposed_records":137504762}]}}""";
}
