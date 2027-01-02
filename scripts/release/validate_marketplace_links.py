#!/usr/bin/env python3

import argparse
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
import xml.etree.ElementTree as ElementTree


class LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.casefold() != "a":
            return
        href = next((value for name, value in attrs if name.casefold() == "href"), None)
        if href is not None:
            self.links.append(href)


def invalid_utm_values(markup):
    collector = LinkCollector()
    collector.feed(markup)
    failures = []
    for href in collector.links:
        for name, value in parse_qsl(urlsplit(href).query, keep_blank_values=True):
            if name.casefold().startswith("utm_") and "`" in value:
                failures.append((href, name, value))
    return failures


def validate_descriptor(path):
    descriptor = ElementTree.parse(path)
    description = descriptor.find("description")
    if description is None or description.text is None:
        raise ValueError(f"Marketplace descriptor has no description: {path}")

    listing_markup = "\n".join(
        element.text for element in descriptor.iter() if element.text is not None
    )
    failures = invalid_utm_values(listing_markup)
    if failures:
        details = "\n".join(
            f"  {name}={value!r} in {href}" for href, name, value in failures
        )
        raise ValueError(
            "Marketplace hrefs must not contain a literal or percent-encoded "
            f"grave accent in UTM values:\n{details}"
        )


def main():
    parser = argparse.ArgumentParser(
        description="Validate decoded UTM values in a generated Marketplace descriptor."
    )
    parser.add_argument("descriptor", type=Path)
    args = parser.parse_args()
    validate_descriptor(args.descriptor)
    print(f"Validated Marketplace hrefs in {args.descriptor}")


if __name__ == "__main__":
    main()
