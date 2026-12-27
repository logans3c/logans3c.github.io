# frozen_string_literal: true

# Site helpers for the logan0x theme.
#
# 1. Obsidian callouts become callout boxes or hidden blocks:
#
#      > [!flag]- The flag
#      > ![screenshot](/assets/img/flag.webp)
#
#    "-" means hidden until opened (a <details> element, so it works without
#    JavaScript), "+" means foldable but open, and no sign means an open box.
# 2. Images get width, height, loading="lazy" and decoding="async", so pages
#    do not jump while screenshots load.
# 3. Tables get a scroll wrapper so they never break the layout on phones.
# 4. Liquid filters: toc_items (contents list) and ordinal (4 -> 4th).
# 5. Post kinds from _data/kinds.yml: one page per kind at /kind/<key>/,
#    redirects from old addresses, and a build error for a post whose kind
#    is missing or not in the list.

require "cgi"
require "uri"

module Logan
  module Callouts
    START = /\A(?<indent>[ \t]{0,3})>[ \t]?\[!(?<type>[A-Za-z][\w-]*)\](?<fold>[+-])?[ \t]*(?<title>.*)\z/.freeze
    QUOTED = /\A[ \t]{0,3}>/.freeze
    FENCE = /\A[ \t]{0,3}(`{3,}|~{3,})/.freeze

    module_function

    def transform(source)
      lines = source.split("\n", -1)
      out = []
      fence = nil
      i = 0
      while i < lines.length
        line = lines[i]
        if fence
          out << line
          fence = nil if line.strip.start_with?(fence) && line.strip.delete(fence[0]).empty?
          i += 1
          next
        end
        if (m = FENCE.match(line))
          fence = m[1]
          out << line
          i += 1
          next
        end
        m = START.match(line)
        unless m
          out << line
          i += 1
          next
        end
        body = []
        i += 1
        while i < lines.length && QUOTED.match?(lines[i])
          body << lines[i].sub(/\A[ \t]{0,3}>[ \t]?/, "")
          i += 1
        end
        out.concat(render(m[:type].downcase, m[:fold], m[:title].strip, transform(body.join("\n"))))
      end
      out.join("\n")
    end

    def render(type, fold, title, inner)
      label = title.empty? ? type.tr("-_", "  ").capitalize : title
      label_html = %(<span class="callout__label" markdown="span">#{escape(label)}</span>)
      if fold
        open = fold == "+" ? " open" : ""
        ["", %(<details class="reveal reveal--#{type}" data-type="#{type}"#{open}>),
         %(<summary class="reveal__cover">#{label_html}<span class="reveal__hint" aria-hidden="true"></span></summary>),
         %(<div class="reveal__content" markdown="1">), "", inner, "", "</div>", "</details>", ""]
      else
        ["", %(<div class="callout callout--#{type}" data-type="#{type}">),
         %(<p class="callout__title">#{label_html}</p>),
         %(<div class="callout__body" markdown="1">), "", inner, "", "</div>", "</div>", ""]
      end
    end

    # Escape HTML but keep characters markdown needs inside the label.
    def escape(text)
      text.gsub("&", "&amp;").gsub("<", "&lt;").gsub(">", "&gt;")
    end
  end

  # Reads the pixel size of PNG, JPEG, GIF and WebP files without extra gems.
  module ImageSize
    module_function

    def of(path)
      File.open(path, "rb") do |f|
        head = f.read(30) || ""
        return png(head) if head.start_with?("\x89PNG".b)
        return gif(head) if head.start_with?("GIF8")
        return webp(head) if head[0, 4] == "RIFF" && head[8, 4] == "WEBP"
        return jpeg(f) if head.start_with?("\xFF\xD8".b)
      end
      nil
    rescue StandardError
      nil
    end

    def png(h) = h[16, 8].unpack("NN")
    def gif(h) = h[6, 4].unpack("vv")

    def webp(h)
      case h[12, 4]
      when "VP8 " then [h[26, 2].unpack1("v") & 0x3fff, h[28, 2].unpack1("v") & 0x3fff]
      when "VP8L"
        b = h[21, 4].unpack1("V")
        [(b & 0x3fff) + 1, ((b >> 14) & 0x3fff) + 1]
      when "VP8X" then [(h[24, 3] + "\0").unpack1("V") + 1, (h[27, 3] + "\0").unpack1("V") + 1]
      end
    end

    def jpeg(f)
      f.seek(2)
      loop do
        marker = f.read(2) or return nil
        return nil unless marker.getbyte(0) == 0xFF
        code = marker.getbyte(1)
        len = f.read(2).unpack1("n")
        if (0xC0..0xCF).cover?(code) && ![0xC4, 0xC8, 0xCC].include?(code)
          h, w = f.read(5).unpack("xnn")
          return [w, h]
        end
        f.seek(len - 2, IO::SEEK_CUR)
      end
    end
  end

  module HtmlTweaks
    IMG = /<img\b([^>]*?)\s*\/?>/m.freeze
    LONE_IMG = %r{<p>\s*(<img\b[^>]*>)\s*</p>}m.freeze

    # A YouTube embed loads Google's player (and its tracking) on every visit.
    # It becomes a play box instead: a link to the video that works without
    # JavaScript, and assets/js/post.js loads the player only after a click.
    YOUTUBE = %r{<iframe\b([^>]*?)\bsrc="https://www\.youtube(?:-nocookie)?\.com/embed/([\w-]+)[^"]*"([^>]*)>\s*</iframe>}m.freeze

    module_function

    def apply(html, site)
      html = html.gsub(YOUTUBE) { video(Regexp.last_match(2), "#{Regexp.last_match(1)} #{Regexp.last_match(3)}") }
      html = html.gsub(IMG) { image(Regexp.last_match(1), site) }
      html = html.gsub(LONE_IMG) { figure(Regexp.last_match(1)) }
      # Wide code can scroll sideways, so keyboard users must be able to focus it.
      html = html.gsub(/<pre\b(?![^>]*tabindex)/, '<pre tabindex="0"')
      html.gsub(/<table\b/, '<div class="table-wrap" tabindex="0" role="region" aria-label="Table"><table')
          .gsub("</table>", "</table></div>")
    end

    # An image alone in a paragraph becomes a figure, and its alt text is shown
    # as the caption when it is a real description (at least three words, not a
    # file name). Screen readers already read the alt text, so the visible
    # caption is hidden from them to avoid reading it twice.
    def figure(img)
      alt = img[/\balt="([^"]*)"/, 1].to_s
      plain = CGI.unescapeHTML(alt).strip
      caption = plain.split.size >= 3 && plain !~ /\.(png|jpe?g|gif|webp|svg)\z/i
      return %(<figure class="shot">#{img}</figure>) unless caption

      %(<figure class="shot">#{img}<figcaption aria-hidden="true">#{alt}</figcaption></figure>)
    end

    def video(id, attrs)
      title = attrs[/\btitle="([^"]*)"/, 1] || "Video"
      %(<figure class="video" data-video="#{id}"><a class="video__link" href="https://www.youtube.com/watch?v=#{id}">) +
        %(<span class="video__play" aria-hidden="true"></span><span class="video__title">#{title}</span>) +
        %(<span class="video__note">Plays from YouTube</span></a></figure>)
    end

    def image(attrs, site)
      extra = +""
      extra << ' loading="lazy"' unless attrs.include?("loading=")
      extra << ' decoding="async"' unless attrs.include?("decoding=")
      if !attrs.include?("width=") && (src = attrs[/\bsrc="([^"]+)"/, 1]) && src.start_with?("/") && !src.start_with?("//")
        file = File.join(site.source, URI.decode_www_form_component(src.sub(%r{\A/+}, "").split(/[?#]/).first.gsub("+", "%2B")))
        if (size = ImageSize.of(file))
          extra << %( width="#{size[0]}" height="#{size[1]}")
        end
      end
      "<img#{attrs}#{extra}>"
    end
  end

  module Filters
    HEADING = %r{<h([23])\b[^>]*\bid="([^"]+)"[^>]*>(.*?)</h\1>}m.freeze

    def toc_items(html)
      html.to_s.scan(HEADING).map do |level, id, inner|
        text = CGI.unescapeHTML(inner.gsub(/<[^>]+>/, "")).strip
        { "level" => level.to_i, "id" => id, "text" => text }
      end
    end

    # [width, height] of a local image, for width/height attributes.
    def image_size(src)
      return nil if src.nil? || src.to_s.empty? || src.to_s.include?("//")

      site = @context.registers[:site]
      path = URI.decode_www_form_component(src.to_s.sub(%r{\A/+}, "").split(/[?#]/).first.gsub("+", "%2B"))
      ImageSize.of(File.join(site.source, path))
    end

    # srcset for a cover image: the -480, -720 and -960 WebP copies made by
    # tools/make-covers.py, plus the original at its real width.
    def cover_srcset(src)
      size = image_size(src) or return nil
      site = @context.registers[:site]
      base = src.to_s.sub(/\.\w+\z/, "")
      parts = [480, 720, 960].filter_map do |w|
        file = File.join(site.source, URI.decode_www_form_component("#{base}-#{w}.webp".sub(%r{\A/+}, "")))
        "#{base}-#{w}.webp #{w}w" if File.exist?(file)
      end
      return nil if parts.empty?

      (parts << "#{src} #{size[0]}w").join(", ")
    end

    def ordinal(number)
      n = number.to_i
      suffix = if (11..13).cover?(n % 100) then "th"
               else { 1 => "st", 2 => "nd", 3 => "rd" }.fetch(n % 10, "th")
               end
      "#{n}#{suffix}"
    end
  end
end

Liquid::Template.register_filter(Logan::Filters)

MARKDOWN_EXT = %w[.md .markdown].freeze

Jekyll::Hooks.register [:pages, :documents], :pre_render do |doc|
  next unless MARKDOWN_EXT.include?(doc.extname.to_s.downcase)
  next unless doc.content&.include?("[!")

  doc.content = Logan::Callouts.transform(doc.content)
end

Jekyll::Hooks.register [:pages, :documents], :post_convert do |doc|
  next unless MARKDOWN_EXT.include?(doc.extname.to_s.downcase)

  doc.content = Logan::HtmlTweaks.apply(doc.content, doc.site)
end

# The stylesheet is small (about 6 KB compressed), so it goes straight into each
# page instead of being a separate request that blocks the first paint. This
# matters most on slow phones and for readers who land on one post from search.
Jekyll::Hooks.register :site, :post_render do |site|
  css = site.pages.find { |p| p.url == "/assets/css/main.css" }&.output
  next unless css

  link = %(<link rel="stylesheet" href="#{site.baseurl}/assets/css/main.css">)
  style = "<style>#{css.strip}</style>"
  (site.pages + site.documents).each do |doc|
    doc.output = doc.output.sub(link, style) if doc.output&.include?(link)
  end
end

# Post kinds. Every post has `kind:` set to a key of _data/kinds.yml; this
# makes a page listing the posts of each kind, and small redirect pages for
# old addresses of a kind (old_urls), so saved links keep working.
module Logan
  class KindPage < Jekyll::PageWithoutAFile
    def initialize(site, key, kind)
      super(site, site.source, "kind/#{key}", "index.html")
      data["layout"] = "kind"
      data["kind"] = key
      data["title"] = kind["plural"]
      data["description"] = kind["description"]
    end
  end

  class RedirectPage < Jekyll::PageWithoutAFile
    def initialize(site, from, to)
      super(site, site.source, from.delete_prefix("/").delete_suffix("/"), "index.html")
      data["layout"] = "redirect"
      data["redirect_to"] = to
      data["sitemap"] = false
    end
  end

  class KindPages < Jekyll::Generator
    safe true

    def generate(site)
      kinds = site.data["kinds"] || {}
      site.posts.docs.each do |post|
        kind = post.data["kind"]
        next if kinds.key?(kind)

        raise Jekyll::Errors::FatalException,
              "#{post.relative_path}: kind #{kind.inspect} is not one of #{kinds.keys.join(", ")} (see _data/kinds.yml)"
      end
      kinds.each do |key, kind|
        site.pages << KindPage.new(site, key, kind)
        Array(kind["old_urls"]).each { |url| site.pages << RedirectPage.new(site, url, "/kind/#{key}/") }
      end
    end
  end
end
