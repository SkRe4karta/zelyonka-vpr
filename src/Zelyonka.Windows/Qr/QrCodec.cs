using System.Text;
using System.Windows.Media.Imaging;
using ZXing;
using ZXing.QrCode;

namespace Zelyonka.Windows;

internal static class QrCodec
{
    internal static void CheckSize(int width, int height)
    {
        if (width < 24 || height < 24 || width > 8192 || height > 8192 || (long)width * height > 16_777_216)
            throw new ClientException("Выделите только QR-код с небольшим полем по краям.");
    }

    internal static BitmapSource Render(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || Encoding.UTF8.GetByteCount(text) > 2900)
            throw new ClientException("Конфигурация слишком велика для QR-кода. Используйте файл.");
        try
        {
            var matrix = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, new Dictionary<EncodeHintType, object>
            {
                [EncodeHintType.CHARACTER_SET] = "UTF-8",
                [EncodeHintType.MARGIN] = 4
            });
            int scale = Math.Max(2, 720 / matrix.Width);
            int side = matrix.Width * scale;
            var bytes = new byte[side * side];
            try
            {
                for (int y = 0; y < side; y++)
                    for (int x = 0; x < side; x++)
                        bytes[y * side + x] = matrix[x / scale, y / scale] ? (byte)0 : (byte)255;
                var image = BitmapSource.Create(side, side, 96, 96, PixelFormats.Gray8, null, bytes, side);
                image.Freeze();
                return image;
            }
            finally { Array.Clear(bytes); }
        }
        catch (WriterException) { throw new ClientException("Используйте файл для передачи этой конфигурации."); }
    }

    internal static string Decode(BitmapSource source)
    {
        int width = source.PixelWidth, height = source.PixelHeight;
        CheckSize(width, height);
        var pixels = new byte[4 * width * height];
        try
        {
            var bitmap = new FormatConvertedBitmap(source, PixelFormats.Bgra32, null, 0);
            bitmap.CopyPixels(pixels, 4 * width, 0);
            return Decode(pixels, width, height);
        }
        finally { Array.Clear(pixels); }
    }

    internal static string Decode(byte[] pixels, int width, int height)
    {
        CheckSize(width, height);
        if (pixels.Length != 4 * width * height) throw new ClientException("Не удалось прочитать изображение.");
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new ZXing.Common.DecodingOptions
            {
                TryHarder = true,
                TryInverted = true,
                PossibleFormats = [BarcodeFormat.QR_CODE]
            }
        };
        var text = reader.Decode(pixels, width, height, RGBLuminanceSource.BitmapFormat.BGRA32)?.Text?.Trim();
        if (string.IsNullOrEmpty(text) || text.Length > RtcShare.Limit || text.Contains('\0'))
            throw new ClientException("QR-код не распознан. Увеличьте код и попробуйте ещё раз.");
        return text;
    }

    internal static string Read(Stream file)
    {
        if (!file.CanSeek || file.Length is <= 0 or > 12 * 1024 * 1024)
            throw new ClientException("Выберите изображение до 12 МБ.");
        var decoder = BitmapDecoder.Create(file, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.None);
        if (decoder is not (PngBitmapDecoder or JpegBitmapDecoder or BmpBitmapDecoder) || decoder.Frames.Count != 1)
            throw new ClientException("Выберите одно изображение PNG, JPEG или BMP.");
        return Decode(decoder.Frames[0]);
    }
}
