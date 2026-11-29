using System.Text.RegularExpressions;

namespace ShadowAudit.API.Services;

// Adivina de que tipo de aparato se trata a partir de su nombre en la red y del fabricante de su MAC.
// Es una estimacion, no una certeza.
public static class DeviceGuess
{
    private static (Regex Pattern, string Kind)[] Build(params (string Pattern, string Kind)[] items) =>
        items.Select(i => (new Regex(i.Pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), i.Kind)).ToArray();

    private static readonly (Regex Pattern, string Kind)[] ByName = Build(
        ("iphone", "iPhone (Apple)"),
        ("ipad", "iPad (Apple)"),
        (@"macbook|imac|mac-?mini|mac-?pro|mac-?studio", "Mac (Apple)"),
        (@"apple-?watch|airpods|homepod|apple-?tv", "Dispositivo Apple"),
        (@"galaxy|sm-[a-z]\d{2,}|samsung", "Samsung (celular, tablet o TV)"),
        (@"redmi|xiaomi|miui|(^|[-_ ])poco([-_ ]|$)", "Xiaomi (celular o tablet)"),
        (@"huawei|(^|[-_ ])honor([-_ ]|$)", "Huawei u Honor (celular o tablet)"),
        (@"oppo|realme|oneplus|(^|[-_ ])vivo([-_ ]|$)", "Celular Android (Oppo, Realme, OnePlus o Vivo)"),
        (@"(^|[-_ ])pixel([-_ ]|$)", "Google Pixel"),
        (@"chromecast|google-?home|googletv|(^|[-_ ])nest([-_ ]|$)", "Dispositivo Google"),
        (@"(^|[-_ ])(echo|alexa)([-_ ]|$)|amazon|fire-?tv|kindle", "Dispositivo Amazon"),
        (@"(^|[-_ ])roku", "Roku"),
        (@"playstation|(^|[-_ ])ps[45]([-_ ]|$)", "PlayStation"),
        ("xbox", "Xbox"),
        ("nintendo", "Nintendo"),
        (@"lg-?tv|webos|bravia|vizio|(^|[-_ ])(smart-?)?tv([-_ ]|$)", "Televisor"),
        (@"printer|epson|laserjet|deskjet|officejet", "Impresora"),
        (@"camera|ipcam|hikvision|dahua|tapo|reolink|ezviz", "Camara IP"),
        (@"desktop-|laptop-|^win-|^pc[-_]|[-_]pc$", "PC o laptop con Windows"),
        ("^android", "Celular o tablet Android"),
        (@"raspberry|esp32|esp8266|^esp-", "Placa electronica (Raspberry o ESP)"));

    private static readonly (Regex Pattern, string Kind)[] ByVendor = Build(
        (@"tp-?link|d-?link|tenda|netgear|zte|ubiquiti|mikrotik|linksys|totolink|mercusys", "Router, repetidor o access point"),
        ("microsoft", "Adaptador virtual de Windows (WSL, Hyper-V o Docker)"),
        (@"gigabyte|asustek|micro-?star|asrock|intel|realtek|dell|lenovo|hewlett|acer|compal|quanta|wistron|pegatron|liteon|azurewave|foxconn|hon hai", "PC o laptop (por su tarjeta de red)"),
        ("apple", "Dispositivo Apple"),
        ("samsung", "Samsung (celular, tablet o TV)"),
        ("xiaomi", "Xiaomi (celular, tablet o aparato del hogar)"),
        ("huawei", "Huawei (celular, router o tablet)"),
        ("google", "Dispositivo Google"),
        ("amazon", "Dispositivo Amazon"),
        ("sony", "Sony (consola, TV o celular)"),
        ("nintendo", "Nintendo"),
        ("espressif", "Aparato IoT (ESP)"),
        ("raspberry", "Raspberry Pi"),
        (@"hikvision|dahua|reolink|tuya|ezviz", "Camara o aparato IoT"));

    public static string? Describe(string? name, string? vendor, bool privateMac)
    {
        if (!string.IsNullOrWhiteSpace(name))
            foreach (var (pattern, kind) in ByName)
                if (pattern.IsMatch(name)) return kind;

        if (!string.IsNullOrWhiteSpace(vendor))
            foreach (var (pattern, kind) in ByVendor)
                if (pattern.IsMatch(vendor)) return kind;

        return privateMac ? "MAC privada: suele ser un celular, tablet o laptop con privacidad activada" : null;
    }
}