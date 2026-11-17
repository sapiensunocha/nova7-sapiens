import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import en from '../locales/en.json';
import fr from '../locales/fr.json';

const saved = localStorage.getItem('xeltis_lang');
const browser = navigator.language?.startsWith('fr') ? 'fr' : 'en';

i18n
  .use(initReactI18next)
  .init({
    resources: {
      en: { translation: en },
      fr: { translation: fr },
    },
    lng: saved || browser,
    fallbackLng: 'en',
    interpolation: { escapeValue: false },
  });

export function setLang(lang) {
  i18n.changeLanguage(lang);
  localStorage.setItem('xeltis_lang', lang);
}

export default i18n;
