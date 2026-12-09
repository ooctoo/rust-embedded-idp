use png::{Decoder, Encoder, Limits, Transformations};
use std::io::Cursor;

const MAX_BYTES: usize = 256 * 1024;
const MAX_SIDE: u32 = 512;

pub(crate) fn normalize_brand_logo(input: &[u8]) -> Result<Vec<u8>, ()> {
    if input.is_empty() || input.len() > MAX_BYTES {
        return Err(());
    }
    let mut source = Cursor::new(input);
    let mut decoder = Decoder::new_with_limits(
        &mut source,
        Limits {
            bytes: 4 * 1024 * 1024,
        },
    );
    decoder.ignore_checksums(false);
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    decoder.set_transformations(Transformations::normalize_to_color8());

    // Validate dimensions before allocating scan lines or the output raster.
    let header = decoder.read_header_info().map_err(|_| ())?;
    if !(1..=MAX_SIDE).contains(&header.width) || !(1..=MAX_SIDE).contains(&header.height) {
        return Err(());
    }
    let mut reader = decoder.read_info().map_err(|_| ())?;
    if reader.info().animation_control.is_some() || reader.info().frame_control.is_some() {
        return Err(());
    }
    let size = reader.output_buffer_size().ok_or(())?;
    let mut pixels = vec![0; size];
    let frame = reader.next_frame(&mut pixels).map_err(|_| ())?;
    reader.finish().map_err(|_| ())?;
    drop(reader);
    if source.position() != input.len() as u64 {
        return Err(());
    }

    // A fresh encoder receives only dimensions, color format, and decoded samples.
    let mut output = Vec::new();
    let mut encoder = Encoder::new(&mut output, frame.width, frame.height);
    encoder.set_color(frame.color_type);
    encoder.set_depth(frame.bit_depth);
    let mut writer = encoder.write_header().map_err(|_| ())?;
    writer
        .write_image_data(&pixels[..frame.buffer_size()])
        .map_err(|_| ())?;
    writer.finish().map_err(|_| ())?;
    if output.len() > MAX_BYTES {
        return Err(());
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use png::{BitDepth, ColorType};

    fn png(width: u32, height: u32, animated: bool) -> Vec<u8> {
        let rgba = vec![0x77; width as usize * height as usize * 4];
        let mut image = Vec::new();
        let mut encoder = Encoder::new(&mut image, width, height);
        encoder.set_color(ColorType::Rgba);
        encoder.set_depth(BitDepth::Eight);
        encoder
            .add_text_chunk("Comment".into(), "private fixture metadata".into())
            .unwrap();
        if animated {
            encoder.set_animated(2, 0).unwrap();
        }
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(&rgba).unwrap();
        if animated {
            writer.write_image_data(&rgba).unwrap();
        }
        writer.finish().unwrap();
        image
    }

    #[test]
    fn brand_logo_reencodes_decoded_pixels_and_discards_metadata() {
        let original = png(MAX_SIDE, MAX_SIDE, false);
        let normalized = normalize_brand_logo(&original).unwrap();
        assert_ne!(original, normalized);
        let mut reader = Decoder::new(Cursor::new(normalized)).read_info().unwrap();
        assert!(reader.info().uncompressed_latin1_text.is_empty());
        let mut data = vec![0; reader.output_buffer_size().unwrap()];
        let frame = reader.next_frame(&mut data).unwrap();
        assert_eq!(
            (frame.width, frame.height, frame.color_type),
            (MAX_SIDE, MAX_SIDE, ColorType::Rgba)
        );
        assert!(data.iter().all(|v| *v == 0x77));
    }

    #[test]
    fn brand_logo_rejects_excess_dimensions_size_animation_and_invalid_images() {
        assert!(normalize_brand_logo(&vec![0; MAX_BYTES + 1]).is_err());
        assert!(normalize_brand_logo(&png(513, 1, false)).is_err());
        assert!(normalize_brand_logo(&png(1, 513, false)).is_err());
        assert!(normalize_brand_logo(&png(2, 2, true)).is_err());
        assert!(normalize_brand_logo(b"<svg/>").is_err());
        let mut image = png(2, 2, false);
        assert!(normalize_brand_logo(&image[..image.len() - 1]).is_err());
        image.extend_from_slice(b"extra");
        assert!(normalize_brand_logo(&image).is_err());
    }
}
