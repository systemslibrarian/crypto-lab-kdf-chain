export const READINGS = [
  { label: 'HKDF panel and RFC vectors', authors: ['H. Krawczyk', 'P. Eronen'], editors: [], title: 'HMAC-based Extract-and-Expand Key Derivation Function (HKDF)', rfc: 'RFC 5869', year: 2010, doi: '10.17487/RFC5869', catalogId: 'CL18604', note: 'Defines the extract and expand operations and supplies the HKDF test vectors.' },
  { label: 'PBKDF2 panel', authors: ['B. Kaliski', 'A. Rusch'], editors: ['K. Moriarty'], title: 'PKCS #5: Password-Based Cryptography Specification Version 2.1', rfc: 'RFC 8018', year: 2017, doi: '10.17487/RFC8018', catalogId: 'CL21397', note: 'Section 5.2 specifies PBKDF2 and its inputs.' },
  { label: 'scrypt panel and RFC vectors', authors: ['C. Percival', 'S. Josefsson'], editors: [], title: 'The scrypt Password-Based Key Derivation Function', rfc: 'RFC 7914', year: 2016, doi: '10.17487/RFC7914', catalogId: null, note: 'Specifies scrypt and supplies the published derivation test vectors.' },
  { label: 'Argon2id panel', authors: ['A. Biryukov', 'D. Dinu', 'D. Khovratovich', 'S. Josefsson'], editors: [], title: 'Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications', rfc: 'RFC 9106', year: 2021, doi: '10.17487/RFC9106', catalogId: 'CL18599', note: 'Defines the Argon2id inputs, output format and implementer test vectors.' },
] as const;

export function citation(item: (typeof READINGS)[number]): string {
  const editors = item.editors.length ? `; ${item.editors.join(', ')} (ed.)` : '';
  return `${item.authors.join(', ')}${editors}. ${item.title}. ${item.rfc}, RFC Editor, ${item.year}.`;
}

export function buildFurtherReading(): HTMLElement {
  const section = document.createElement('section');
  section.id = 'further-reading';
  section.setAttribute('aria-labelledby', 'further-reading-title');
  const heading = document.createElement('h2');
  heading.id = 'further-reading-title';
  heading.textContent = 'Further reading';
  const intro = document.createElement('p');
  intro.textContent = 'These RFCs define the four key-derivation functions used in the panels above.';
  const list = document.createElement('ul');
  list.setAttribute('role', 'list');
  for (const item of READINGS) {
    const entry = document.createElement('li');
    entry.setAttribute('role', 'listitem');
    if (item.catalogId) entry.dataset.paperId = item.catalogId;
    const label = document.createElement('strong');
    label.textContent = `${item.label}. `;
    const link = document.createElement('a');
    link.href = `https://doi.org/${item.doi}`;
    link.textContent = `doi:${item.doi}`;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    entry.append(label, `${citation(item)} `, link, `. ${item.note}`);
    list.append(entry);
  }
  section.append(heading, intro, list);
  return section;
}
