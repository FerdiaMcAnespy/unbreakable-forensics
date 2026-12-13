//! The Map view: every location candidate from the bundle as a pin, with one
//! shape and colour per kind of record, and a Google Maps link for each point.
//! The data comes from the findings table (finder "location"), so the Python
//! side needs no change: the map shows what the location step already found.

use eframe::egui::{Color32, Pos2, Rect, Stroke, Vec2};
use rusqlite::Connection;

/// One location candidate, read from the bundle's findings and provenance tables.
#[derive(Debug, Clone, PartialEq)]
pub struct MapPoint {
    pub id: i64,
    pub kind: String,
    pub provider: String,
    pub latitude: f64,
    pub longitude: f64,
    pub time_utc: String,
    pub physical_address: Option<u64>,
    pub memory_label: String,
}

/// The kinds the location finder reports, with the same labels the run report uses.
pub const KINDS: &[(&str, &str)] = &[
    ("nmea-fix", "NMEA GPS fix"),
    ("location-record", "Android Location record"),
    ("labelled-pair", "labelled latitude and longitude pair"),
    ("json-pair", "JSON latitude and longitude pair"),
    (
        "e7-pair",
        "E7 latitude and longitude pair (location history layout)",
    ),
    ("map-link", "map link or geo address"),
    (
        "location-object",
        "Location object in app memory (binary heuristic)",
    ),
];

/// The label the report uses for a kind, or a plain fallback for anything new.
pub fn label_for(kind: &str) -> &str {
    KINDS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, label)| *label)
        .unwrap_or("other location candidate")
}

/// Pin shapes, so the kinds stay tellable apart even without colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Circle,
    Ring,
    Square,
    Diamond,
    TriangleUp,
    TriangleDown,
    Cross,
}

/// Every kind gets its own shape, including kinds a newer finder may add.
pub fn shape_for(kind: &str) -> Shape {
    match kind {
        "nmea-fix" => Shape::Circle,
        "location-record" => Shape::Square,
        "labelled-pair" => Shape::Diamond,
        "json-pair" => Shape::TriangleUp,
        "e7-pair" => Shape::TriangleDown,
        "map-link" => Shape::Ring,
        _ => Shape::Cross,
    }
}

/// Every kind gets its own colour as well, so two kinds never look the same.
pub fn colour_for(kind: &str) -> Color32 {
    match kind {
        "nmea-fix" => Color32::from_rgb(230, 80, 80),
        "location-record" => Color32::from_rgb(90, 190, 120),
        "labelled-pair" => Color32::from_rgb(235, 160, 60),
        "json-pair" => Color32::from_rgb(70, 150, 220),
        "e7-pair" => Color32::from_rgb(190, 120, 220),
        "map-link" => Color32::from_rgb(240, 220, 100),
        _ => Color32::from_rgb(200, 200, 200),
    }
}

/// The same colours as web colours, for the street map page the viewer can write.
pub fn css_colour_for(kind: &str) -> &'static str {
    match kind {
        "nmea-fix" => "#e65050",
        "location-record" => "#5abe78",
        "labelled-pair" => "#eba03c",
        "json-pair" => "#4696dc",
        "e7-pair" => "#be78dc",
        "map-link" => "#f0dc64",
        _ => "#c8c8c8",
    }
}

/// Text with the characters that mean something in HTML made safe for a popup.
fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
}

/// A self-contained street map page: every candidate as a coloured circle on
/// OpenStreetMap tiles (Leaflet from its own web site), a popup per pin with its
/// record and a Google Maps link, and the bounds fitted to the points. The page
/// is written beside the bundle and only loads map pictures when it is opened.
/// Leaflet 1.9.4 (BSD 2-Clause, `viewer/assets/leaflet/LICENSE`), from the npm registry's
/// `leaflet-1.9.4.tgz`, whose SHA-512 matched the registry's published integrity value
/// Written into the page, so nothing is loaded from a third party's
/// script host; only OpenStreetMap's map pictures are fetched when the page is opened.
const LEAFLET_JS: &str = include_str!("../assets/leaflet/leaflet.js");
const LEAFLET_CSS: &str = include_str!("../assets/leaflet/leaflet.css");

pub fn street_map_html(points: &[MapPoint]) -> String {
    let mut markers = String::new();
    for point in points {
        let mut popup = format!(
            "<b>{}</b><br>latitude {:.6}, longitude {:.6}",
            html_escape(label_for(&point.kind)),
            point.latitude,
            point.longitude
        );
        if !point.provider.is_empty() {
            popup.push_str(&format!("<br>Provider: {}", html_escape(&point.provider)));
        }
        if !point.time_utc.is_empty() {
            popup.push_str(&format!("<br>Time (UTC): {}", html_escape(&point.time_utc)));
        }
        popup.push_str(&format!(
            " <a href=\"{}\" target=\"_blank\">Open in Google Maps</a>",
            google_maps_url(point.latitude, point.longitude)
        ));
        // serde_json writes the popup as a JavaScript string literal, quotes and all.
        let popup_literal = serde_json::to_string(&popup).unwrap_or_else(|_| "\"\"".to_string());
        markers.push_str(&format!(
            "        L.circleMarker([{:.6}, {:.6}], {{\"radius\": 7, \"fillOpacity\": 0.9, \"fillColor\": \"{}\"}}).addTo(map).bindPopup({});\n",
            point.latitude,
            point.longitude,
            css_colour_for(&point.kind),
            popup_literal
        ));
    }
    let (south, north, west, east) = points.iter().fold(
        (f64::MAX, f64::MIN, f64::MAX, f64::MIN),
        |(s, n, w, e), p| {
            (
                s.min(p.latitude),
                n.max(p.latitude),
                w.min(p.longitude),
                e.max(p.longitude),
            )
        },
    );
    format!(
        "<\u{21}DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Unbreakable Forensics map</title>\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<style>\n{LEAFLET_CSS}\n</style>\n<script>\n{LEAFLET_JS}\n</script>\n<style>body {{ margin: 0 }} #map {{ height: 100vh }}</style>\n</head>\n<body>\n<div id=\"map\"></div>\n<p style=\"position: fixed; bottom: 0; background: #fff; margin: 0; padding: 2px 6px; font: 12px sans-serif\">Location candidates from an Unbreakable Forensics viewer bundle. A candidate is not proof the phone was at that place. The map library is inside this page; only the map pictures are loaded, from OpenStreetMap, when this page is opened.</p>\n<script>\n    var map = L.map('map');\n    L.tileLayer('https://tile.openstreetmap.org/{{z}}/{{x}}/{{y}}.png', {{\n        maxZoom: 19,\n        attribution: '&copy; <a href=\"https://www.openstreetmap.org/copyright\">OpenStreetMap</a> contributors'\n    }}).addTo(map);\n    map.fitBounds([[{south:.6}, {west:.6}], [{north:.6}, {east:.6}]], {{padding: [30, 30]}});\n{markers}</script>\n</body>\n</html>\n"
    )
}

/// The Google Maps link for a point, in the same form the run report writes.
pub fn google_maps_url(latitude: f64, longitude: f64) -> String {
    format!("https://www.google.com/maps?q={latitude:.6},{longitude:.6}")
}

fn coordinate(value: &serde_json::Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

/// One findings row as a map point, or None when the row holds no usable position.
/// Mirrors the Python finder's own bounds check: anything outside latitude
/// -90..90 or longitude -180..180 is not a position and is dropped.
pub fn point_from_row(
    id: i64,
    kind: &str,
    fields: &str,
    physical_address: Option<u64>,
    memory_label: &str,
) -> Option<MapPoint> {
    let row: serde_json::Value = serde_json::from_str(fields).ok()?;
    let latitude = coordinate(row.get("latitude")?)?;
    let longitude = coordinate(row.get("longitude")?)?;
    if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
        return None;
    }
    let text = |key: &str| {
        row.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    Some(MapPoint {
        id,
        kind: kind.to_string(),
        provider: text("provider"),
        time_utc: text("time_utc"),
        latitude,
        longitude,
        physical_address,
        memory_label: memory_label.to_string(),
    })
}

/// Every location candidate in the bundle, in findings order.
pub fn load(db: &Connection) -> Vec<MapPoint> {
    let Ok(mut statement) = db.prepare(
        "SELECT f.id, f.kind, f.fields, f.physical_address, p.memory_label \
         FROM findings f LEFT JOIN provenance p ON p.finding_id = f.id \
         WHERE f.finder = 'location' ORDER BY f.id",
    ) else {
        return Vec::new();
    };
    let rows = statement
        .query_map([], |row| {
            let fields: String = row.get(2)?;
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                fields,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, Option<String>>(4)?.unwrap_or_default(),
            ))
        })
        .map(|rows| rows.filter_map(Result::ok).collect::<Vec<_>>())
        .unwrap_or_default();
    rows.into_iter()
        .filter_map(|(id, kind, fields, address, memory_label)| {
            point_from_row(
                id,
                &kind,
                &fields,
                address.map(|value| value as u64),
                &memory_label,
            )
        })
        .collect()
}

/// Where a pin sits in the drawing rectangle. Latitude runs bottom to top and
/// longitude left to right, as on a paper map. A single point sits in the middle,
/// and points outside the others (a wild outlier) are clamped to the edge.
pub fn project(latitude: f64, longitude: f64, points: &[MapPoint], rect: Rect) -> Pos2 {
    let (mut min_lat, mut max_lat) = (latitude, latitude);
    let (mut min_lon, mut max_lon) = (longitude, longitude);
    for point in points {
        min_lat = min_lat.min(point.latitude);
        max_lat = max_lat.max(point.latitude);
        min_lon = min_lon.min(point.longitude);
        max_lon = max_lon.max(point.longitude);
    }
    let fraction = |value: f64, min: f64, max: f64| {
        if (max - min).abs() < f64::EPSILON {
            0.5
        } else {
            ((value - min) / (max - min)).clamp(0.0, 1.0)
        }
    };
    let across = fraction(longitude, min_lon, max_lon);
    let up = fraction(latitude, min_lat, max_lat);
    Pos2::new(
        rect.left() + across as f32 * rect.width(),
        rect.bottom() - up as f32 * rect.height(),
    )
}

/// Draw one pin in its kind's shape and colour, with the given outline.
pub fn draw_pin(
    painter: &eframe::egui::Painter,
    point: Pos2,
    shape: Shape,
    colour: Color32,
    stroke: eframe::egui::Stroke,
    size: f32,
) {
    use eframe::egui::Shape as Draw;
    match shape {
        Shape::Circle => {
            painter.circle_filled(point, size, colour);
        }
        Shape::Ring => {
            painter.circle_stroke(point, size, Stroke::new(2.5, colour));
        }
        Shape::Square => {
            painter.rect_filled(
                Rect::from_center_size(point, Vec2::splat(size * 2.0)),
                2.0,
                colour,
            );
        }
        Shape::Diamond => {
            painter.add(Draw::convex_polygon(
                vec![
                    point + Vec2::new(0.0, -size * 1.4),
                    point + Vec2::new(size * 1.4, 0.0),
                    point + Vec2::new(0.0, size * 1.4),
                    point + Vec2::new(-size * 1.4, 0.0),
                ],
                colour,
                stroke,
            ));
        }
        Shape::TriangleUp => {
            painter.add(Draw::convex_polygon(
                vec![
                    point + Vec2::new(0.0, -size * 1.5),
                    point + Vec2::new(size * 1.3, size * 1.1),
                    point + Vec2::new(-size * 1.3, size * 1.1),
                ],
                colour,
                stroke,
            ));
        }
        Shape::TriangleDown => {
            painter.add(Draw::convex_polygon(
                vec![
                    point + Vec2::new(0.0, size * 1.5),
                    point + Vec2::new(size * 1.3, -size * 1.1),
                    point + Vec2::new(-size * 1.3, -size * 1.1),
                ],
                colour,
                stroke,
            ));
        }
        Shape::Cross => {
            let arm = size * 1.4;
            for direction in [Vec2::new(1.0, 0.0), Vec2::new(0.0, 1.0)] {
                painter.line_segment(
                    [point - direction * arm, point + direction * arm],
                    Stroke::new(2.5, colour),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(kind: &str, latitude: f64, longitude: f64) -> MapPoint {
        MapPoint {
            id: 1,
            kind: kind.to_string(),
            provider: String::new(),
            latitude,
            longitude,
            time_utc: String::new(),
            physical_address: None,
            memory_label: String::new(),
        }
    }

    #[test]
    fn google_maps_url_matches_the_report_form() {
        assert_eq!(
            google_maps_url(51.5, -0.12),
            "https://www.google.com/maps?q=51.500000,-0.120000"
        );
    }

    #[test]
    fn every_known_kind_gets_its_own_shape_and_colour() {
        let shapes: Vec<Shape> = KINDS.iter().map(|(kind, _)| shape_for(kind)).collect();
        let colours: Vec<Color32> = KINDS.iter().map(|(kind, _)| colour_for(kind)).collect();
        for i in 0..KINDS.len() {
            for j in (i + 1)..KINDS.len() {
                assert_ne!(
                    shapes[i], shapes[j],
                    "kinds {} and {} share a shape",
                    KINDS[i].0, KINDS[j].0
                );
                assert_ne!(
                    colours[i], colours[j],
                    "kinds {} and {} share a colour",
                    KINDS[i].0, KINDS[j].0
                );
            }
            assert_eq!(label_for(KINDS[i].0), KINDS[i].1);
        }
    }

    #[test]
    fn a_single_point_sits_in_the_middle_and_north_is_up() {
        let rect = Rect::from_min_size(Pos2::new(0.0, 0.0), Vec2::new(100.0, 100.0));
        let only = point("nmea-fix", 10.0, 20.0);
        let middle = project(
            only.latitude,
            only.longitude,
            std::slice::from_ref(&only),
            rect,
        );
        assert_eq!(middle, Pos2::new(50.0, 50.0));
        let two = [point("nmea-fix", 10.0, 20.0), point("nmea-fix", 20.0, 20.0)];
        let south = project(10.0, 20.0, &two, rect);
        let north = project(20.0, 20.0, &two, rect);
        assert!(south.y > north.y, "a larger latitude must be drawn higher");
    }

    #[test]
    fn rows_without_a_usable_position_are_dropped() {
        assert!(point_from_row(
            1,
            "nmea-fix",
            r#"{"latitude":"7.7","longitude":"-7.7"}"#,
            None,
            ""
        )
        .is_some());
        assert!(point_from_row(1, "nmea-fix", r#"{"latitude":"7.7"}"#, None, "").is_none());
        assert!(point_from_row(1, "nmea-fix", "not json", None, "").is_none());
        assert!(point_from_row(
            1,
            "nmea-fix",
            r#"{"latitude":91.0,"longitude":0.0}"#,
            None,
            ""
        )
        .is_none());
        assert!(point_from_row(
            1,
            "nmea-fix",
            r#"{"latitude":"abc","longitude":0.0}"#,
            None,
            ""
        )
        .is_none());
    }

    #[test]
    fn fields_are_read_as_text_or_numbers() {
        let read = point_from_row(
            7,
            "nmea-fix",
            r#"{"provider":"gps","latitude":"7.744444","longitude":-7.744444,"time_utc":"2026-11-20T10:11:12Z"}"#,
            Some(0x1234),
            "anonymous (app memory)",
        )
        .unwrap();
        assert_eq!(read.provider, "gps");
        assert_eq!(read.time_utc, "2026-11-20T10:11:12Z");
        assert_eq!(read.latitude, 7.744444);
        assert_eq!(read.longitude, -7.744444);
        assert_eq!(read.physical_address, Some(0x1234));
        assert_eq!(read.memory_label, "anonymous (app memory)");
    }

    #[test]
    fn css_colours_match_the_pin_colours() {
        for (kind, _) in KINDS {
            let colour = colour_for(kind);
            let css = css_colour_for(kind);
            let (r, g, b) = (colour.r(), colour.g(), colour.b());
            assert_eq!(
                css,
                format!("#{r:02x}{g:02x}{b:02x}"),
                "the street map page colour for {kind} must match the pin colour"
            );
        }
    }

    #[test]
    fn the_street_map_page_holds_every_pin_and_its_links() {
        let points = vec![
            point("nmea-fix", 7.711111, -7.711111),
            MapPoint {
                id: 2,
                kind: "json-pair".to_string(),
                provider: "a \"quoted\" provider".to_string(),
                latitude: 7.744444,
                longitude: -7.744444,
                time_utc: "2026-11-20T11:02:03Z".to_string(),
                physical_address: None,
                memory_label: String::new(),
            },
        ];
        let page = street_map_html(&points);
        assert!(page.contains("L.circleMarker([7.711111, -7.711111]"));
        assert!(page.contains("L.circleMarker([7.744444, -7.744444]"));
        // one marker line per point, and the same count of Google Maps links
        assert_eq!(page.matches("L.circleMarker").count(), 2);
        assert_eq!(page.matches("www.google.com/maps").count(), 2);
        assert!(page.contains("#e65050") && page.contains("#4696dc"));
        assert!(page.contains("https://www.openstreetmap.org/copyright"));
        // quotes in a provider cannot break out of the popup string
        assert!(!page.contains("\"quoted\" provider"));
        // the bounds are the extremes of both points
        assert!(page.contains("[[7.711111, -7.744444], [7.744444, -7.711111]]"));
    }

    #[test]
    fn the_street_map_page_carries_leaflet_itself_and_loads_no_script_from_elsewhere() {
        let page = street_map_html(&[point("nmea-fix", 7.711111, -7.711111)]);
        assert!(!page.contains("unpkg"));
        assert!(!page.contains("<script src") && !page.contains("<link"));
        assert!(page.contains(LEAFLET_JS) && page.contains(LEAFLET_CSS));
        assert!(LEAFLET_JS.contains("Leaflet 1.9.4") || LEAFLET_JS.contains("\"1.9.4\""));
        // every script element is closed, so the page's own content is not swallowed by one
        assert_eq!(page.matches("<script>").count(), 2);
        assert_eq!(page.matches("</script>").count(), 2);
        let body = page.find("<div id=\"map\">").unwrap();
        assert!(
            page[..body].matches("<script>").count() == page[..body].matches("</script>").count()
        );
    }
}
