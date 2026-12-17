import './styles.css';
import { mountAgentGuardApp } from './app';

const root = document.getElementById('app');
if (root) {
  mountAgentGuardApp(root);
}
